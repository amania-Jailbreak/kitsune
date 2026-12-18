/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Native file commands; each operation goes through an actual BSD syscall. */
typedef unsigned long W;
typedef unsigned char Byte;
struct Result { W n; unsigned failed; };
static struct Result call(W selector,W a,W b,W c) {
    register W x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x16 __asm__("x16")=selector;
    unsigned ex;
    __asm__ volatile("svc #0x80\n\tcset %w[e],cs" : "+r"(x0),[e]"=&r"(ex) :
        "r"(x1),"r"(x2),"r"(x16) : "cc","memory");
    return (struct Result){x0,ex};
}
#define P(x) ((W)(x))
enum { NOENT=2, EINTR=4, EXIST=17, NOTDIR=20, ISDIR=21, EINVAL=22, NAMETOOLONG=63,
       O_WRONLY=1, O_CREAT=512, O_NOFOLLOW=256, O_CLOEXEC=0x1000000 };
#define HELPER __attribute__((unused))
static HELPER W len(const char*s){W n=0;while(s[n])++n;return n;}
static HELPER int equal(const char *a,const char *b){
    while(*a&&*a==*b){++a;++b;}return *a==*b;
}
static HELPER int out(unsigned fd,const char*s,W n){
    while(n) {
        struct Result r=call(4,fd,P(s),n);
        if(r.failed&&r.n==EINTR)continue;
        if(r.failed||!r.n||r.n>n)return 0;
        n-=r.n;s+=r.n;
    }
    return 1;
}
static HELPER void text(const char*s){(void)out(2,s,len(s));}
static HELPER const char *why(W e){
    switch(e){
    case 1:return "operation not permitted";
    case 2:return "no such file or directory";
    case 13:return "permission denied";
    case 17:return "file exists";
    case 18:return "cross-device operation not supported";
    case 20:return "not a directory";
    case 21:return "is a directory";
    case 22:return "invalid argument";
    case 28:return "no space left";
    case 30:return "read-only filesystem";
    case 45:return "operation not supported";
    case 63:return "name too long";
    case 66:return "directory not empty";
    case 78:return "system call not implemented";
    default:return "filesystem error";
    }
}
static HELPER int failure(const char *app,const char *path,W error){
    text(app);text(": ");text(path);text(": ");text(why(error));text("\n");return 1;
}
static HELPER int mode(const char*s,W*out_mode){
    W n=0;
    if(!*s)return 0;
    while(*s){if(*s<'0'||*s>'7'||n>0777)return 0;n=8*n+(*s++-'0');}
    *out_mode=n;return 1;
}
static HELPER W little(const Byte *p,unsigned n){
    W v=0;for(unsigned i=0;i<n;++i)v|=(W)p[i]<<(i*8);return v;
}
static HELPER int isdir(const Byte *s){return (little(s+4,2)&0170000)==0040000;}
static HELPER int isfile(const Byte *s){return (little(s+4,2)&0170000)==0100000;}
static HELPER struct Result statname(const char*s,Byte*p){return call(188,P(s),P(p),0);}
static HELPER int skipdash(const char*s){return equal(s,"--");}

#if FILE_CMD==1
static W mkparents(const char *path,W bits,int all){
    if(!all){const struct Result r=call(136,P(path),bits,0);return r.failed?r.n:0;}
    const W n=len(path);if(n>=1024)return NAMETOOLONG;
    if(!n)return NOENT;
    char local[1024];for(W j=0;j<=n;++j)local[j]=path[j];
    for(W i=0;i<=n;++i){
        if((local[i]!='/'&&local[i])||!i||local[i-1]=='/')continue;
        const char save=local[i];local[i]=0;
        struct Result r=call(136,P(local),save?0777:bits,0);
        if(r.failed&&r.n==EXIST){
            _Alignas(8) Byte meta[144];
            r=statname(local,meta);
            if(!r.failed&&!isdir(meta))return NOTDIR;
        }
        if(r.failed)return r.n;
        local[i]=save;
    }
    return 0;
}
static int command(int argc,char**argv){
    int i=1,all=0,status=0;W bits=0777;
    while(i<argc&&argv[i][0]=='-'&&argv[i][1]){
        if(skipdash(argv[i])){++i;break;}
        if(equal(argv[i],"-p"))all=1;
        else if(equal(argv[i],"-m")&&i+1<argc&&mode(argv[i+1],&bits))++i;
        else {text("usage: mkdir [-p] [-m octal] directory ...\n");return 1;}
        ++i;
    }
    if(i==argc){text("mkdir: missing operand\n");return 1;}
    for(;i<argc;++i){W r=mkparents(argv[i],bits,all);if(r)status=failure("mkdir",argv[i],r);}
    return status;
}
#elif FILE_CMD==2 || FILE_CMD==3
static int command(int argc,char**argv){
#if FILE_CMD==2
    const char*app="rmdir";const W selector=137;
#else
    const char*app="rm";const W selector=10;
#endif
    int i=1,force=0,status=0;
    while(i<argc&&argv[i][0]=='-'&&argv[i][1]){
        if(skipdash(argv[i])){++i;break;}
#if FILE_CMD==3
        if(equal(argv[i],"-f")){force=1;++i;continue;}
#endif
        text(app);text(": unsupported option\n");return 1;
    }
    if(i==argc){if(force)return 0;text(app);text(": missing operand\n");return 1;}
    for(;i<argc;++i){
        struct Result r=call(selector,P(argv[i]),0,0);
        if(r.failed&&!(force&&r.n==NOENT))status=failure(app,argv[i],r.n);
    }
    return status;
}
#elif FILE_CMD==4 || FILE_CMD==5
static W destination(const char*source,const char*target,char *buf,const char **actual){
    _Alignas(8) Byte sb[144];
    struct Result r=statname(target,sb);
    *actual=target;
    if(r.failed&&r.n!=NOENT)return r.n;
    if(r.failed||!isdir(sb))return 0;
    W t=len(target),s=len(source);
    while(s&&source[s-1]=='/')--s;
    W start=s;while(start&&source[start-1]!='/')--start;
    if(s==start)return EINVAL;
    if(t>=1024||s-start>=1023-t)return NAMETOOLONG;
    for(W i=0;i<t;++i)buf[i]=target[i];
    if(t&&buf[t-1]!='/')buf[t++]='/';
    for(W i=start;i<s;++i)buf[t++]=source[i];
    buf[t]=0;*actual=buf;
    return 0;
}

#if FILE_CMD==4
static int command(int argc,char**argv){
    int i=1;if(i<argc&&skipdash(argv[i]))++i;
    if(i+2!=argc){text("usage: mv source destination\n");return 1;}
    const char *dst;char scratch[1024];
    W err=destination(argv[i],argv[i+1],scratch,&dst);
    if(err)return failure("mv",argv[i+1],err);
    struct Result r=call(128,P(argv[i]),P(dst),0);
    return r.failed?failure("mv",dst,r.n):0;
}
#else
static int command(int argc,char**argv){
    int i=1;if(i<argc&&skipdash(argv[i]))++i;
    if(i+2!=argc){text("usage: cp source destination\n");return 1;}
    const char *src=argv[i],*dst;char scratch[1024];
    W err=destination(src,argv[i+1],scratch,&dst);
    if(err)return failure("cp",argv[i+1],err);
    struct Result s=call(5,P(src),O_CLOEXEC,0);
    if(s.failed)return failure("cp",src,s.n);
    _Alignas(8) Byte sa[144],sb[144];
    struct Result st=call(189,s.n,P(sa),0);
    if(st.failed||!isfile(sa)){
        (void)call(6,s.n,0,0);return failure("cp",src,st.failed?st.n:ISDIR);
    }
    struct Result d=call(5,P(dst),O_WRONLY|O_CREAT|O_CLOEXEC,little(sa+4,2)&0777);
    if(d.failed){(void)call(6,s.n,0,0);return failure("cp",dst,d.n);}
    st=call(189,d.n,P(sb),0);
    int status=0;
    if(st.failed||!isfile(sb))status=failure("cp",dst,st.failed?st.n:ISDIR);
    else if(little(sa,4)==little(sb,4)&&little(sa+8,8)==little(sb+8,8)){
        text("cp: source and destination are the same file\n");status=1;
    } else {
        struct Result trunc=call(201,d.n,0,0);
        if(trunc.failed)status=failure("cp",dst,trunc.n);
    }
    char block[2048];
    while(!status){
        struct Result b=call(3,s.n,P(block),sizeof(block));
        if(b.failed&&b.n==EINTR)continue;
        if(b.failed||b.n>sizeof(block)){status=failure("cp",src,b.n);break;}
        if(!b.n)break;
        if(!out((unsigned)d.n,block,b.n)){status=failure("cp",dst,5);break;}
    }
    struct Result c=call(6,d.n,0,0);
    if(c.failed&&!status)status=failure("cp",dst,c.n);
    c=call(6,s.n,0,0);
    if(c.failed&&!status)status=failure("cp",src,c.n);
    return status;
}
#endif
#elif FILE_CMD==6
static int command(int argc,char**argv){
    int i=1,status=0,nocreate=0;
    if(i<argc&&equal(argv[i],"-c")){++i;nocreate=1;}
    if(i<argc&&skipdash(argv[i]))++i;
    if(i==argc){text("usage: touch [-c] file ...\n");return 1;}
    for(;i<argc;++i){
        const char *path=argv[i];struct Result r=call(138,P(path),0,0);
        if(r.failed&&r.n==NOENT&&!nocreate){
            struct Result fd=call(5,P(path),O_WRONLY|O_CREAT|O_CLOEXEC,0666);
            if(fd.failed){status=failure("touch",path,fd.n);continue;}
            struct Result c=call(6,fd.n,0,0);
            if(c.failed){status=failure("touch",path,c.n);continue;}
            r=call(138,P(path),0,0);
        }
        if(r.failed&&!(nocreate&&r.n==NOENT))status=failure("touch",path,r.n);
    }
    return status;
}
#elif FILE_CMD==7
static int command(int argc,char**argv){
    int i=1,status=0;W bits;
    if(i<argc&&skipdash(argv[i]))++i;
    if(i+1>=argc||!mode(argv[i],&bits)){text("usage: chmod octal file ...\n");return 1;}
    for(++i;i<argc;++i){
        struct Result r=call(15,P(argv[i]),bits,0);
        if(r.failed)status=failure("chmod",argv[i],r.n);
    }
    return status;
}
#endif
_Noreturn void kitsune_file(int argc,char **argv){call(1,(W)command(argc,argv),0,0);for(;;){}}

/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Native pathname commands using the actual guest cwd and VFS identity. */
typedef unsigned long Size;
typedef unsigned char Byte;
extern long write(int,const void *,Size);
extern char *getcwd(char *,Size);
extern char *getenv(const char *);
extern int stat(const char *,void *);
extern int access(const char *,int);
extern int open(const char *,int,...);
extern int close(int);
extern int fcntl(int,int,...);
extern long readlink(const char *,char *,Size);
extern int *__error(void);
extern _Noreturn void _exit(int);

/* Use real eager imports in the tiny Darwin launcher profile. */
static __typeof__(&write) volatile call_write __attribute__((unused))=write;
#define write call_write
static __typeof__(&getcwd) volatile call_getcwd __attribute__((unused))=getcwd;
#define getcwd call_getcwd
static __typeof__(&getenv) volatile call_getenv __attribute__((unused))=getenv;
#define getenv call_getenv
static __typeof__(&stat) volatile call_stat __attribute__((unused))=stat;
#define stat call_stat
static __typeof__(&access) volatile call_access __attribute__((unused))=access;
#define access call_access
static __typeof__(&open) volatile call_open __attribute__((unused))=open;
#define open call_open
static __typeof__(&close) volatile call_close __attribute__((unused))=close;
#define close call_close
static __typeof__(&fcntl) volatile call_fcntl __attribute__((unused))=fcntl;
#define fcntl call_fcntl
static __typeof__(&readlink) volatile call_readlink __attribute__((unused))=readlink;
#define readlink call_readlink
static __typeof__(&__error) volatile call___error __attribute__((unused))=__error;
#define __error call___error
static __typeof__(&_exit) volatile call__exit __attribute__((unused))=_exit;
#define _exit call__exit
static int same(const char *a,const char *b){
    while(*a&&*a==*b){++a;++b;}return *a==*b;
}
static Size len(const char *s){Size n=0;while(s[n])++n;return n;}
static int out(int fd,const char *s,Size n){
    while(n){
        long k=write(fd,s,n);
        if(k<0&&*__error()==4)continue;
        if(k<=0||(Size)k>n)return -1;
        s+=k;n-=(Size)k;
    }
    return 0;
}
static __attribute__((unused)) int show(const char *s,Size n){return out(1,s,n)||out(1,"\n",1);}
static int fail(const char *s){(void)out(2,s,len(s));return 1;}

#if PATH_CMD==1
static unsigned long le(const Byte *p,unsigned n){
    unsigned long a=0;for(unsigned i=0;i<n;++i)a|=(unsigned long)p[i]<<(8*i);return a;
}
static int logical_path(const char *p){
    if(!p||*p!='/')return 0;
    for(const char *s=p+1;*s;){
        while(*s=='/')++s;
        const char *a=s;while(*s&&*s!='/')++s;
        if(s-a==1&&a[0]=='.')return 0;
        if(s-a==2&&a[0]=='.'&&a[1]=='.')return 0;
    }
    // Public Darwin LP64 stat64 st_dev byte 0 and st_ino byte 8.
    _Alignas(8) Byte a[144],b[144];
    if(stat(p,a)<0||stat(".",b)<0)return 0;
    return le(a,4)==le(b,4)&&le(a+8,8)==le(b+8,8);
}
static int command(int ac,char **av){
    int physical=0,i=1;
    for(;i<ac;++i){
        if(same(av[i],"--")){++i;break;}
        if(!av[i][0]||av[i][0]!='-'||!av[i][1])break;
        for(Size j=1;av[i][j];++j){
            if(av[i][j]=='P')physical=1;
            else if(av[i][j]=='L')physical=0;
            else return fail("usage: pwd [-LP]\n");
        }
    }
    if(i!=ac)return fail("usage: pwd [-LP]\n");
    char physical_path[1024];
    const char *p=physical?0:getenv("PWD");
    if(!logical_path(p))p=getcwd(physical_path,sizeof(physical_path));
    if(!p)return fail("pwd: cannot resolve working directory\n");
    return show(p,len(p));
}
#elif PATH_CMD==2
static int command(int ac,char **av){
    int i=1;if(i<ac&&same(av[i],"--"))++i;
    if(ac-i<1||ac-i>2)return fail("usage: basename path [suffix]\n");
    const char *s=av[i++];Size end=len(s);
    if(!end)return show(s,0);
    while(end&&s[end-1]=='/')--end;
    if(!end)return show("/",1);
    Size start=end;while(start&&s[start-1]!='/')--start;
    if(i<ac){
        const char *suffix=av[i];Size n=len(suffix);
        if(n&&n<end-start){
            Size j=0;while(j<n&&suffix[j]==s[end-n+j])++j;
            if(j==n)end-=n;
        }
    }
    return show(s+start,end-start);
}
#elif PATH_CMD==3
static int command(int ac,char **av){
    int i=1;if(i<ac&&same(av[i],"--"))++i;
    if(i==ac)return fail("usage: dirname path [...]\n");
    for(;i<ac;++i){
        const char *s=av[i];Size end=len(s);
        while(end&&s[end-1]=='/')--end;
        const char *v=s;
        if(!end){v=*s?"/":".";end=1;}
        else {
            while(end&&s[end-1]!='/')--end;
            if(!end){v=".";end=1;}
            else while(end>1&&s[end-1]=='/')--end;
        }
        if(show(v,end))return 1;
    }
    return 0;
}
#elif PATH_CMD==4
static int executable(const char *path) {
    _Alignas(8) Byte meta[144];
    return access(path,1)==0 && stat(path,meta)==0
        && (((unsigned)meta[4]|((unsigned)meta[5]<<8))&0170000)==0100000;
}
static int lookup(const char *name,const char *path,int all) {
    for(const char *p=name;*p;++p)if(*p=='/')return executable(name)?show(name,len(name))==0:0;
    const Size n=len(name); if(!n)return 0;
    int found=0;
    while(1){
        Size d=0;while(path[d]&&path[d]!=':')++d;
        char file[1024];
        if(d<sizeof(file)-1) {
            const Size prefix=d?d+1:2;
            if(n<sizeof(file)-prefix) {
                Size i=0;
                if(d){for(;i<d;++i)file[i]=path[i];file[i++]='/';}
                else {file[i++]='.';file[i++]='/';}
                for(Size j=0;j<=n;++j)file[i+j]=name[j];
                if(executable(file)) {
                    if(show(file,i+n))return 0;
                    found=1;if(!all)return 1;
                }
            }
        }
        if(!path[d])break;
        path+=d+1;
    }
    return found;
}
static int command(int ac,char **av) {
    int all=0,i=1,result=0;
    if(i<ac&&same(av[i],"-a")){all=1;++i;}
    if(i<ac&&same(av[i],"--"))++i;
    if(i>=ac)return fail("usage: which [-a] command [...]\n");
    const char *path=getenv("PATH");if(!path)path="/usr/bin:/bin";
    for(;i<ac;++i)if(!lookup(av[i],path,all))result=1;
    return result;
}
#elif PATH_CMD==5 || PATH_CMD==6
static int canonical(const char *path,char *outpath) {
    const int fd=open(path,0);
    if(fd<0)return -1;
    const int r=fcntl(fd,50,outpath);
    const int close_err=close(fd);
    return r<0||close_err<0?-1:0;
}
static int command(int ac,char **av) {
    int i=1,result=0;
#if PATH_CMD==5
    int no_nl=0,follow=0;
    while(i<ac&&av[i][0]=='-'&&av[i][1]){
        if(same(av[i],"--")){++i;break;}
        for(Size j=1;av[i][j];++j){
            if(av[i][j]=='n')no_nl=1;
            else if(av[i][j]=='f')follow=1;
            else return fail("usage: readlink [-nf] path [...]\n");
        }
        ++i;
    }
#else
    const int follow=1,no_nl=0;
    if(i<ac&&same(av[i],"--"))++i;
#endif
    if(i==ac)return fail("path operand missing\n");
    for(;i<ac;++i){
        char b[1024];b[sizeof(b)-1]=0;long n;
        if(follow){n=canonical(av[i],b)<0?-1:(long)len(b);}
        else n=readlink(av[i],b,sizeof(b));
        if(n<0||(Size)n>=sizeof(b)){
            (void)out(2,av[i],len(av[i]));
            const char *m=follow?": cannot resolve path\n":": cannot read link\n";
            result=fail(m);
        } else if(out(1,b,(Size)n)||(!no_nl&&out(1,"\n",1)))result=1;
    }
    return result;
}
#endif

_Noreturn void kitsune_path(int argc,char **argv){_exit(command(argc,argv));__builtin_unreachable();}

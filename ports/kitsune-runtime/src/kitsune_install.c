/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original directory-only install profile. Ownership comes from the
 * guest account DB and every mutation is enforced by the kernel. */
typedef unsigned long W;
typedef unsigned Id;
struct R { W n; unsigned err; };
static struct R call(W n,W a,W b,W c,W d){
    register W x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=d,x16 __asm__("x16")=n;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[e],cs": "+r"(x0),[e]"=&r"(carry)
        : "r"(x1),"r"(x2),"r"(x3),"r"(x16):"cc","memory");
    return (struct R){x0,carry};
}
#define P(p) ((W)(p))
#define KEEP ((Id)-1)
enum { ENOENT=2,EINTR=4,ENOTDIR=20,EINVAL=22,ELOOP=62,ENAMETOOLONG=63,
       O_NOFOLLOW=256,O_DIRECTORY=0x100000,O_CLOEXEC=0x1000000,
       AT_SYMLINK_NOFOLLOW=0x20,AT_FDCWD=-2 };
static int last_error;
int *__error(void){return &last_error;}
static long unix_result(struct R r){
    if(r.err){last_error=(int)r.n;return -1;}
    return (long)r.n;
}
int open(const char *path,int flags,...){return (int)unix_result(call(5,P(path),(W)flags,0,0));}
long read(int fd,void *buf,W n){return unix_result(call(3,(W)fd,P(buf),n,0));}
int close(int fd){return (int)unix_result(call(6,(W)fd,0,0,0));}
/* Keep these declarations type-identical across translation units. */
struct passwd {char *name,*public_password;Id uid,gid;long change;char *classification,*gecos,*home,*shell;long expire;int fields;};
struct group {char *gr_name,*gr_passwd;Id gr_gid;char **gr_mem;};
extern struct passwd *getpwnam(const char *);
extern struct group *getgrnam(const char *);

struct Stat64 { unsigned dev; unsigned short mode,nlink; W ino; Id uid,gid;
    unsigned char unused[144-24]; } __attribute__((aligned(8)));
_Static_assert(sizeof(struct Stat64)==144&&__builtin_offsetof(struct Stat64,uid)==16,"Darwin stat64 ABI");

static int equal(const char *a,const char *b){while(*a&&*a==*b){++a;++b;}return *a==*b;}
static W len(const char *s){W n=0;while(s[n])++n;return n;}
static void text(const char *s){
    W n=len(s);
    while(n){
        struct R wrote=call(4,2,P(s),n,0);
        if(wrote.err&&wrote.n==EINTR)continue;
        if(wrote.err||!wrote.n||wrote.n>n)return;
        s+=wrote.n;n-=wrote.n;
    }
}
static const char *why(W n){
    switch(n){
    case 1:return "operation not permitted";
    case ENOENT:return "no such file or directory";
    case 13:return "permission denied";
    case 17:return "already exists";
    case ENOTDIR:return "not a directory";
    case 28:return "no space left";
    case 30:return "read-only filesystem";
    case ELOOP:return "symbolic link refused";
    case ENAMETOOLONG:return "name too long";
    default:return "guest operation failed";
    }
}
static int parse(const char *s,Id base,Id max,Id *out){
    if(!*s)return 0;
    Id n=0;
    for(;*s;++s){
        if(*s<'0'||(Id)(*s-'0')>=base)return 0;
        Id d=(Id)(*s-'0');if(n>(max-d)/base)return 0;
        n=n*base+d;
    }
    *out=n;return 1;
}
static int getid(const char *s,int user,Id *out){
    if(user){
        struct passwd *r=getpwnam(s);
        if(r){*out=r->uid;return r->uid!=KEEP;}
    }else{
        struct group *r=getgrnam(s);
        if(r){*out=r->gr_gid;return r->gr_gid!=KEEP;}
    }
    return parse(s,10,KEEP-1,out);
}
static int dir_open(int dir,const char *path){
    return (int)unix_result(call(463,(W)dir,P(path),O_NOFOLLOW|O_DIRECTORY|O_CLOEXEC,0));
}
static W install_dir(const char *path,Id owner,Id group,Id mode){
    W size=len(path);
    if(!size)return ENOENT;
    if(size>=1024)return ENAMETOOLONG;
    const char *p=path;
    int fd=(int)dir_open(AT_FDCWD,*p=='/'?"/":".");
    if(fd<0)return (W)last_error;
    if(*p=='/')while(*p=='/')++p;
    W error=0;
    Id euid=(Id)call(25,0,0,0,0).n,egid=(Id)call(43,0,0,0,0).n;
    struct Stat64 st;
    while(*p){
        char name[256]; W n=0;
        while(*p&&*p!='/'){
            if(n==sizeof(name)-1){error=ENAMETOOLONG;goto out;}
            name[n++]=*p++;
        }
        name[n]=0;while(*p=='/')++p;
        struct R info=call(470,(W)fd,P(name),P(&st),AT_SYMLINK_NOFOLLOW);
        if(info.err&&info.n==ENOENT){
            if(euid!=0&&((owner!=KEEP&&owner!=euid)||(group!=KEEP&&group!=egid))){
                error=1;goto out;
            }
            struct R mk=call(475,(W)fd,P(name),0755,0);
            if(mk.err&&mk.n!=17){error=mk.n;goto out;}
            info=call(470,(W)fd,P(name),P(&st),AT_SYMLINK_NOFOLLOW);
        }
        if(info.err){error=info.n;goto out;}
        if((st.mode&0170000)==0120000){error=ELOOP;goto out;}
        if((st.mode&0170000)!=0040000){error=ENOTDIR;goto out;}
        int child=(int)dir_open(fd,name);
        if(child<0){error=(W)last_error;goto out;}
        close(fd);fd=child;
    }
    struct R stat=call(339,(W)fd,P(&st),0,0);
    if(stat.err){error=stat.n;goto out;}
    if((owner!=KEEP&&owner!=st.uid)||(group!=KEEP&&group!=st.gid)){
        struct R ch=call(123,(W)fd,owner,group,0);
        if(ch.err){error=ch.n;goto out;}
    }
    if(mode!=KEEP&&(st.mode&07777)!=mode){
        struct R ch=call(124,(W)fd,mode,0,0);
        if(ch.err){error=ch.n;goto out;}
    }
out:
    close(fd);
    return error;
}
static int command(int argc,char **argv){
    int dirs=0,i=1;
    Id owner=KEEP,group=KEEP,mode=KEEP;
    for(;i<argc;++i){
        const char *s=argv[i];
        if(equal(s,"--")){++i;break;}
        if(s[0]!='-'||!s[1])break;
        if(equal(s,"-d"))dirs=1;
        else if(equal(s,"-o")||equal(s,"-g")||equal(s,"-m")){
            if(++i==argc)goto usage;
            if(s[1]=='m'){
                if(!parse(argv[i],8,01777,&mode)){text("install: unsupported mode\n");return 1;}
            }else if(!getid(argv[i],s[1]=='o',s[1]=='o'?&owner:&group)){
                text("install: unknown guest owner or group: ");text(argv[i]);text("\n");return 1;
            }
        }else goto usage;
    }
    if(!dirs||i==argc)goto usage;
    /* New intermediary directories must be openable even if the caller's
     * inherited umask is 0777. The dedicated process sets only its own mask. */
    struct R mask=call(60,0,0,0,0);
    if(mask.err){text("install: cannot set creation mode\n");return 1;}
    int status=0;
    for(;i<argc;++i){
        W err=install_dir(argv[i],owner,group,mode);
        if(err){
            text("install: ");text(argv[i]);text(": ");text(why(err));text("\n");status=1;
        }
    }
    return status;
usage:
    text("usage: install -d [-o owner] [-g group] [-m octal] [--] directory ...\n");return 1;
}
_Noreturn void kitsune_install(int argc,char **argv){
    call(1,(W)command(argc,argv),0,0,0);for(;;){}
}

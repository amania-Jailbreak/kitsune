/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original static Kitsune ls. Directory records: specs/50_vfs_contract.jsonl.
 * This kernel exposes that record layout at syscall 196 (not 344). */
typedef unsigned long u64;
typedef unsigned char byte;
enum { SYS_EXIT=1, SYS_WRITE=4, SYS_OPEN=5, SYS_CLOSE=6, SYS_LSTAT=190,
       SYS_GETDIRENTRIES=196, MAX_NAMES=256, MAX_NAME=255 };
struct reply {u64 value;unsigned error;};
static struct reply call(u64 nr,u64 a,u64 b,u64 c,u64 d) {
    register u64 x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=d;
    register u64 x16 __asm__("x16")=nr;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[carry], cs" : "+r"(x0),[carry]"=&r"(carry)
                    : "r"(x1),"r"(x2),"r"(x3),"r"(x16) : "cc","memory");
    return (struct reply){x0,carry};
}
static char names[MAX_NAMES][MAX_NAME+1];
static unsigned order[MAX_NAMES];
static u64 length(const char *s) {u64 n=0;while(s[n])++n;return n;}
static int write_text(unsigned fd,const char*s) {
    u64 n=length(s);
    while(n) {
        struct reply r=call(SYS_WRITE,fd,(u64)s,n,0);
        if(r.error&&r.value==4)continue;
        if(r.error || !r.value || r.value>n)return 0;
        n-=r.value;s+=r.value;
    }
    return 1;
}
static int compare(const char*a,const char*b) {
    while(*a&&*a==*b){++a;++b;}
    return (unsigned char)*a-(unsigned char)*b;
}
static unsigned le16(const byte*p){return (unsigned)p[0]|((unsigned)p[1]<<8);}
static int problem(const char *path,const char *message) {
    (void)(write_text(2,"ls: ")&&write_text(2,path)&&write_text(2,": ")
           &&write_text(2,message)&&write_text(2,"\n"));
    return 1;
}
static const char *reason(u64 e) {
    if(e==2)return "No such file or directory";
    if(e==13)return "Permission denied";
    if(e==20)return "Not a directory";
    return "filesystem error";
}
static u64 le_word(const byte *p,unsigned n) {
    u64 v=0;for(unsigned i=0;i<n;++i)v|=(u64)p[i]<<(8*i);return v;
}
static int decimal(u64 n) {
    char b[21];unsigned i=20;b[20]=0;
    do {b[--i]=(char)('0'+n%10);n/=10;}while(n);
    return write_text(1,b+i);
}
/* Print actual metadata only. The initial read-only roots do not yet report
 * meaningful timestamps; omit them instead of inventing a date. */
static int detail(const byte *st) {
    const unsigned mode=le16(st+4);
    char fmt[12]="---------- ";
    switch(mode&0170000) {
    case 0040000:fmt[0]='d';break;
    case 0120000:fmt[0]='l';break;
    case 0020000:fmt[0]='c';break;
    case 0060000:fmt[0]='b';break;
    case 0010000:fmt[0]='p';break;
    case 0140000:fmt[0]='s';break;
    case 0100000:break;
    default:fmt[0]='?';break;
    }
    const char access[]="rwx";
    for(unsigned i=0;i<9;++i)if(mode&(1u<<(8-i)))fmt[1+i]=access[i%3];
    if(mode&04000)fmt[3]=fmt[3]=='x'?'s':'S';
    if(mode&02000)fmt[6]=fmt[6]=='x'?'s':'S';
    if(mode&01000)fmt[9]=fmt[9]=='x'?'t':'T';
    return write_text(1,fmt)&&decimal(le16(st+6))&&write_text(1," ")
        &&decimal(le_word(st+16,4))&&write_text(1," ")
        &&decimal(le_word(st+20,4))&&write_text(1," ")
        &&decimal(le_word(st+96,8))&&write_text(1," ");
}
static int name_result(const char *label,const byte *st,int long_listing) {
    return (!long_listing||detail(st))&&write_text(1,label)&&write_text(1,"\n");
}
static int listing(const char *path,int show_all,int title,int long_listing,int dir_as_file) {
    /* The negotiated stat mode is the u16 at byte 4. */
    byte data[1024];
    struct reply status=call(SYS_LSTAT,(u64)path,(u64)data,0,0);
    if(status.error)return problem(path,reason(status.value));
    if(dir_as_file||(le16(data+4)&0170000)!=0040000)
        return name_result(path,data,long_listing)?0:problem(path,"write failed");
    status=call(SYS_OPEN,(u64)path,0,0,0);
    if(status.error)return problem(path,reason(status.value));
    u64 fd=status.value,offset=0;
    unsigned total=0;
    const char *failure=0;
    for(;;) {
        struct reply r=call(SYS_GETDIRENTRIES,fd,(u64)data,sizeof(data),(u64)&offset);
        if(r.error){failure=reason(r.value);break;}
        if(!r.value)break;
        if(r.value>sizeof(data)){failure="invalid directory block";break;}
        for(u64 i=0;i<r.value;) {
            if(r.value-i<22){failure="short directory record";break;}
            const byte *p=data+i;
            unsigned record=le16(p+16), n=le16(p+18);
            if(record<22 || (record&7) || record>r.value-i ||
               !n || n>MAX_NAME || 21+n>=record || p[21+n]) {
                failure="invalid directory record";break;
            }
            for(unsigned j=0;j<n;++j) if(!p[21+j] || p[21+j]=='/') {
                failure="invalid directory name";break;
            }
            if(failure)break;
            const int dots=(n==1&&p[21]=='.')||(n==2&&p[21]=='.'&&p[22]=='.');
            if(show_all==2||(show_all==1&&!dots)||p[21]!='.') {
                if(total==MAX_NAMES){failure="directory exceeds this ls entry limit";break;}
                for(unsigned j=0;j<n;++j)names[total][j]=(char)p[21+j];
                names[total][n]=0;
                unsigned at=total;
                while(at&&compare(names[order[at-1]],names[total])>0) {
                    order[at]=order[at-1];--at;
                }
                order[at]=total++;
            }
            i+=record;
        }
        if(failure)break;
    }
    status=call(SYS_CLOSE,fd,0,0,0);
    if(failure)return problem(path,failure);
    if(status.error)return problem(path,"close failed");
    if(title&&!(write_text(1,path)&&write_text(1,":\n")))return problem(path,"write failed");
    int result=0;
    for(unsigned i=0;i<total;++i) {
        const char *item=names[order[i]];
        if(long_listing) {
            char child[1024];
            u64 plen=length(path),nlen=length(item);
            const int slash=plen&&path[plen-1]!='/';
            if(plen>=sizeof(child)||nlen>=sizeof(child)-plen-(u64)slash) {
                result|=problem(path,"child path too long");continue;
            }
            for(u64 j=0;j<plen;++j)child[j]=path[j];
            if(slash)child[plen++]='/';
            for(u64 j=0;j<=nlen;++j)child[plen+j]=item[j];
            const struct reply s=call(SYS_LSTAT,(u64)child,(u64)data,0,0);
            if(s.error){result|=problem(child,reason(s.value));continue;}
        }
        if(!name_result(item,data,long_listing))return problem(path,"write failed");
    }
    return result;
}
__attribute__((noreturn)) void kitsune_ls(u64 argc,const char **argv) {
    u64 next=1;
    int show_all=0, long_listing=0, dir_as_file=0, result=0;
    while(next<argc&&argv[next][0]=='-'&&argv[next][1]) {
        const char *opt=argv[next++];
        if(compare(opt,"--")==0)break;
        for(unsigned i=1;opt[i];++i) {
            if(opt[i]=='a')show_all=2;
            else if(opt[i]=='A'){if(show_all!=2)show_all=1;}
            else if(opt[i]=='l'||opt[i]=='n')long_listing=1;
            else if(opt[i]=='1')long_listing=0;
            else if(opt[i]=='d')dir_as_file=1;
            else {result=problem(opt,"unsupported option (use -aAldn1 or --)");goto done;}
        }
    }
    if(next==argc)result=listing(".",show_all,0,long_listing,dir_as_file);
    else {
        int title=argc-next>1;
        for(;next<argc;++next)result|=listing(argv[next],show_all,title,long_listing,dir_as_file);
    }
done:
    (void)call(SYS_EXIT,(unsigned)result,0,0,0);
    __builtin_trap();
}

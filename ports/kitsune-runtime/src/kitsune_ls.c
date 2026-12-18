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
static int listing(const char *path,int show_all,int title) {
    /* The negotiated stat mode is the u16 at byte 4. */
    byte data[1024];
    struct reply status=call(SYS_LSTAT,(u64)path,(u64)data,0,0);
    if(status.error)return problem(path,reason(status.value));
    if((le16(data+4)&0170000)!=0040000)
        return (write_text(1,path)&&write_text(1,"\n"))?0:problem(path,"write failed");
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
            if(show_all||p[21]!='.') {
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
    for(unsigned i=0;i<total;++i)
        if(!(write_text(1,names[order[i]])&&write_text(1,"\n")))return problem(path,"write failed");
    return 0;
}
__attribute__((noreturn)) void kitsune_ls(u64 argc,const char **argv) {
    u64 next=1;
    int show_all=0, result=0;
    while(next<argc&&argv[next][0]=='-'&&argv[next][1]) {
        const char *opt=argv[next++];
        if(compare(opt,"--")==0)break;
        for(unsigned i=1;opt[i];++i) {
            if(opt[i]=='a')show_all=1;
            else {result=problem(opt,"unsupported option (use -a or --)");goto done;}
        }
    }
    if(next==argc)result=listing(".",show_all,0);
    else {
        int title=argc-next>1;
        for(;next<argc;++next)result|=listing(argv[next],show_all,title);
    }
done:
    (void)call(SYS_EXIT,(unsigned)result,0,0,0);
    __builtin_trap();
}

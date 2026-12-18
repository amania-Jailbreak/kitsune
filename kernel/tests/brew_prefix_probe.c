/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long U;
struct Ret {U value,side;unsigned carry;};
static struct Ret call(U n,U a,U b,U c,U d){
    register U x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=d,x16 __asm__("x16")=n;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[f],cs": "+r"(x0),"+r"(x1),[f]"=&r"(carry)
        : "r"(x2),"r"(x3),"r"(x16):"cc","memory");
    return (struct Ret){x0,x1,carry};
}
#define P(x) ((U)(x))
static _Noreturn void done(unsigned status){call(1,status,0,0,0);for (;;){}}
#define CHECK(p,c) do { if (!(p)) done(c); } while (0)
#define SAY(s) call(4,1,P(s),sizeof(s)-1,0)
static int ok(struct Ret r,U n){return !r.carry&&r.value==n;}
static int err(struct Ret r,U n){return r.carry&&r.value==n;}
static struct Ret open_(const char *s,U flags){return call(5,P(s),flags,0644,0);}
static struct Ret link_(const char *dest,const char *name){return call(57,P(dest),P(name),0,0);}
static struct Ret rm_(const char *name){return call(10,P(name),0,0,0);}
static int close_(U f){return ok(call(6,f,0,0,0),0);}
struct stat64 {unsigned dev;unsigned short mode,nlink;U ino;unsigned uid,gid,rdev,pad;U dt[8],size,rest[9];};
static struct stat64 prefix,tmp,metadata;
enum { SAMPLE=7000, BLOCK=4096 };
static char bytes[32*BLOCK],got[SAMPLE];
static int stat_(const char *s,struct stat64 *b){return ok(call(338,P(s),P(b),0,0),0);}
static struct Ret md(const char *s){return call(136,P(s),0755,0,0);}
static struct Ret access_(const char *s,U mode){return call(33,P(s),mode,0,0);}
static struct Ret eaccess(const char *s,U mode){return call(466,(U)-2,P(s),mode,0x10);}
static struct Ret uid(U n){return call(183,n,0,0,0);}
_Noreturn void probe(void){
    const U create=2|512|2048;
    CHECK(stat_("/tmp",&tmp)&&tmp.mode==0041777&&stat_("/opt/homebrew",&prefix)
          &&prefix.mode==0040755&&prefix.uid==501&&prefix.gid==20&&prefix.dev!=tmp.dev
          &&err(open_("/opt/homebrew/lower-only",0),2),11);
    CHECK(ok(uid(502),0)&&err(md("/opt/homebrew/outsider"),13)
          &&err(open_("/opt/homebrew/nope",create),13)
          &&ok(access_("/opt/homebrew",2),0)&&err(eaccess("/opt/homebrew",2),13),12);
    CHECK(ok(uid(0),0)&&ok(call(181,20,0,0,0),0)&&ok(call(23,501,0,0,0),0)
          &&ok(access_("/opt/homebrew",3),0)
          &&ok(md("/opt/homebrew/Cellar"),0)&&ok(md("/opt/homebrew/Cellar/hello"),0)
          &&ok(md("/opt/homebrew/Cellar/hello/2.12.3"),0),13);
    const char *target="/opt/homebrew/Cellar/hello/2.12.3/actual";
    for(U i=0;i<sizeof(bytes);++i)bytes[i]=(char)(i*21+(i>>8)*31+3);
    struct Ret fd=open_(target,create);
    CHECK(!fd.carry&&ok(call(4,fd.value,P(bytes),SAMPLE,0),SAMPLE)&&close_(fd.value)
          &&stat_(target,&metadata)&&metadata.uid==501&&metadata.gid==20&&metadata.dev==prefix.dev
          &&metadata.size==SAMPLE,14);
    CHECK(ok(link_("Cellar/hello/2.12.3/actual","/opt/homebrew/linked"),0)
          &&err(call(128,P(target),P("/tmp/cross"),0,0),18),15);
    fd=open_("/opt/homebrew/linked",0);
    CHECK(!fd.carry&&ok(call(3,fd.value,P(got),sizeof(got),0),sizeof(got))&&close_(fd.value),16);
    for(U i=0;i<SAMPLE;++i)CHECK(bytes[i]==got[i],17);
    CHECK(err(md("/opt/new"),30)&&err(open_("/opt/readonly",1),30)
          &&err(md("/opt/homebrew/../escape"),30)&&err(md("/opt/homebrew/../../escape"),30)
          &&ok(link_("../readonly","/opt/homebrew/outbound"),0)
          &&err(open_("/opt/homebrew/outbound",1),30),18);
    struct Ret pool_a=open_("/opt/homebrew/pool-a",create),pool_b=open_("/opt/homebrew/pool-b",create);
    CHECK(!pool_a.carry&&!pool_b.carry
          &&ok(call(4,pool_a.value,P(bytes),32*BLOCK,0),32*BLOCK)
          &&ok(call(4,pool_b.value,P(bytes),30*BLOCK,0),30*BLOCK)
          &&close_(pool_a.value)&&close_(pool_b.value),21);
    fd=open_("/opt/homebrew/full",create);
    CHECK(!fd.carry&&err(call(4,fd.value,P(bytes),1,0),28)&&close_(fd.value),22);
    fd=open_("/tmp/actual",create);
    CHECK(!fd.carry&&err(call(4,fd.value,P(bytes),SAMPLE,0),27)
          &&ok(call(4,fd.value,P(bytes),16,0),16)&&close_(fd.value)
          &&stat_("/tmp/actual",&metadata)&&metadata.dev==tmp.dev&&metadata.size==16,19);
    CHECK(err(rm_("/opt/homebrew"),16)
          &&err(call(137,P("/opt/homebrew"),0,0,0),16)
          &&err(call(128,P("/opt/homebrew"),P("/tmp/root"),0,0),16),20);
    SAY("[brew-prefix-ram] UID501 nested write/read, outsider denial and mount separation PASS\n");
    done(30);
}

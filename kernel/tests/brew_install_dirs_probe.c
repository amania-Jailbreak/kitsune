/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long W;
struct Ret {W v,side;unsigned carry;};
static struct Ret call(W n,W a,W b,W c,W d){
    register W x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=d,x16 __asm__("x16")=n;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[f],cs": "+r"(x0),"+r"(x1),[f]"=&r"(carry)
        : "r"(x2),"r"(x3),"r"(x16):"cc","memory");
    return (struct Ret){x0,x1,carry};
}
#define P(x) ((W)(x))
static _Noreturn void done(unsigned status){call(1,status,0,0,0);for (;;){}}
#define CHECK(p,c) do { if (!(p)) done(c); } while (0)
#define SAY(s) call(4,1,P(s),sizeof(s)-1,0)
static int ok(struct Ret r,W n){return !r.carry&&r.v==n;}
static int err(struct Ret r,W n){return r.carry&&r.v==n;}
struct st {unsigned dev;unsigned short mode,nlink;W ino;unsigned uid,gid;char tail[144-24];};
static int owned(const char *path,unsigned mode,unsigned uid,unsigned gid){
    struct st s;
    return ok(call(338,P(path),P(&s),0,0),0)&&s.mode==mode&&s.uid==uid&&s.gid==gid;
}
static const char *const env[]={0};
static void run(const char *const *argv,unsigned want,unsigned fail){
    struct Ret child=call(2,0,0,0,0);
    CHECK(!child.carry,fail);
    if(child.side){
        CHECK(ok(call(181,20,0,0,0),0)&&ok(call(23,501,0,0,0),0),fail);
        CHECK(ok(call(60,0777,0,0,0),022),fail);
        call(59,P(argv[0]),P(argv),P(env),0);
        done(fail);
    }
    unsigned word=123;
    CHECK(ok(call(7,child.v,P(&word),0,0),child.v)&&word==want*256,fail);
}
#define UT "/usr/bin/install"
#define TOP "/opt/homebrew"
#define DIR TOP "/existing"
#define RUN(n,f,...) run((const char *const[]){UT,"-d",__VA_ARGS__,0},n,f)
_Noreturn void probe(void){
    CHECK(ok(call(136,P(DIR),0755,0,0),0)&&ok(call(16,P(DIR),501,77,0),0)
          &&owned(DIR,0040755,501,77),10);
    RUN(0,11,"-o","developer","-g","staff","-m","0750",DIR,TOP "/Cellar/hello/2");
    CHECK(owned(DIR,0040750,501,20)&&owned(TOP "/Cellar",0040755,501,20)
          &&owned(TOP "/Cellar/hello/2",0040750,501,20),12);
    RUN(0,13,"-o","501","-g","20","-m","0700",TOP "/numeric");
    CHECK(owned(TOP "/numeric",0040700,501,20),14);
    RUN(1,15,"-o","rootguest","-g","staff","-m","0777",TOP "/root-denied");
    struct st s;
    CHECK(err(call(338,P(TOP "/root-denied"),P(&s),0,0),2),16);
    RUN(1,17,"-o","developer","-g","admins","-m","0777",DIR);
    CHECK(owned(DIR,0040750,501,20),18);
    RUN(1,19,"-o","not-in-passwd","-g","staff",TOP "/unknown");
    CHECK(err(call(338,P(TOP "/unknown"),P(&s),0,0),2),20);
    CHECK(ok(call(136,P(TOP "/root-only"),0755,0,0),0),21);
    RUN(1,22,"-o","developer","-g","staff","-m","0777",TOP "/root-only");
    CHECK(owned(TOP "/root-only",0040755,0,0),23);
    CHECK(ok(call(57,P("existing"),P(TOP "/as-link"),0,0),0),24);
    RUN(1,25,"-o","developer","-g","staff","-m","777",TOP "/as-link");
    CHECK(owned(DIR,0040750,501,20),26);
    CHECK(ok(call(181,20,0,0,0),0)&&ok(call(23,501,0,0,0),0)
          &&err(call(16,P(DIR),0,(unsigned)-1,0),1)&&err(call(16,P(DIR),501,77,0),1)
          &&err(call(16,P(TOP "/root-only"),(unsigned)-1,20,0),1),27);
    SAY("[brew-install-dirs] real install -d paths, owner/group/mode and denied privilege PASS\n");
    done(30);
}

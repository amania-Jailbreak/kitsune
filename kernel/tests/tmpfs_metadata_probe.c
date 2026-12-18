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
static _Noreturn void done(unsigned c){call(1,c,0,0,0);for (;;){}}
#define CHECK(p,c) do { if (!(p)) done(c); } while (0)
#define SAY(s) call(4,1,P(s),sizeof(s)-1,0)
static int ok(struct Ret r,U n){return !r.carry&&r.value==n;}
static int err(struct Ret r,U n){return r.carry&&r.value==n;}
struct Timespec {long sec,nsec;};
struct Timeval {long sec;int usec,pad;};
struct Stat {unsigned dev;unsigned short mode,nlink;U ino;unsigned uid,gid,rdev,pad;
             struct Timespec a,m,c,b;U size,rest[9];};
_Static_assert(__builtin_offsetof(struct Stat,a)==32 && __builtin_offsetof(struct Stat,b)==80,
               "Darwin LP64 stat times");
static struct Ret open_(const char *path,unsigned flags,unsigned mode){
    return call(5,P(path),flags,mode,0);
}
static int stat_(const char *path,struct Stat *out){return ok(call(338,P(path),P(out),0,0),0);}
static int fstat_(U fd,struct Stat *out){return ok(call(339,fd,P(out),0,0),0);}
static int within(struct Timespec x,long lo,long hi){return x.sec>=lo&&x.sec<=hi&&x.nsec==0;}
static int equals(struct Timespec x,long sec,long nsec){return x.sec==sec&&x.nsec==nsec;}

_Noreturn void probe(void){
    const unsigned create=2|512|2048;
    struct Timeval before,after;
    CHECK(ok(call(116,P(&before),0,0,0),0)&&before.sec>1700000000,11);
    CHECK(ok(call(60,0,0,0,0),022),12);
    struct Ret pub=open_("/tmp/public",create,0666), priv=open_("/tmp/private",create,0600);
    CHECK(!pub.carry&&!priv.carry,13);
    struct Stat st;
    CHECK(stat_("/tmp",&st)&&st.mode==0041777&&st.b.sec>1700000000
          &&err(call(15,P("/tmp"),0777,0,0),1),14);
    CHECK(fstat_(priv.value,&st)&&ok(call(116,P(&after),0,0,0),0)
          &&within(st.a,before.sec,after.sec)&&within(st.m,before.sec,after.sec)
          &&within(st.c,before.sec,after.sec)&&within(st.b,before.sec,after.sec),15);
    CHECK(ok(call(182,20,0,0,0),0)&&ok(call(183,501,0,0,0),0),16);
    struct Timeval explicit_[2]={{111,90123,0},{222,678901,0}};
    CHECK(err(call(15,P("/tmp/public"),0600,0,0),1)
          &&err(call(124,pub.value,0600,0,0),1)
          &&err(call(138,P("/tmp/public"),P(explicit_),0,0),1)
          &&err(call(138,P("/tmp/private"),0,0,0),13)
          &&ok(call(138,P("/tmp/public"),0,0,0),0)
          &&err(call(10,P("/tmp/public"),0,0,0),1),17);
    CHECK(ok(call(183,0,0,0,0),0)&&ok(call(181,20,0,0,0),0)
          &&ok(call(23,501,0,0,0),0),18);
    struct Ret own=open_("/tmp/owned",create,0640);
    CHECK(!own.carry&&fstat_(own.value,&st)&&st.uid==501&&st.gid==20,19);
    const struct Timespec birth=st.b;
    CHECK(ok(call(15,P("/tmp/owned"),01600,0,0),0)&&fstat_(own.value,&st)&&st.mode==0101600
          &&err(call(15,P("/tmp/owned"),04600,0,0),45)
          &&fstat_(own.value,&st)&&st.mode==0101600
          &&ok(call(124,own.value,0644,0,0),0)&&stat_("/tmp/owned",&st)&&st.mode==0100644,20);
    CHECK(ok(call(138,P("/tmp/owned"),P(explicit_),0,0),0)&&fstat_(own.value,&st)
          &&equals(st.a,111,90123000)&&equals(st.m,222,678901000)
          &&equals(st.b,birth.sec,birth.nsec)&&st.c.sec>1700000000,21);
    explicit_[0].sec=333;explicit_[1].usec=1000000;
    CHECK(err(call(139,own.value,P(explicit_),0,0),22)
          &&err(call(139,own.value,1,0,0),14)
          &&fstat_(own.value,&st)&&equals(st.a,111,90123000)&&equals(st.m,222,678901000),22);
    explicit_[1].usec=9;
    CHECK(ok(call(139,own.value,P(explicit_),0,0),0)&&fstat_(own.value,&st)
          &&equals(st.a,333,90123000)&&equals(st.m,222,9000),23);
    CHECK(ok(call(116,P(&before),0,0,0),0)&&ok(call(139,own.value,0,0,0),0)
          &&ok(call(116,P(&after),0,0,0),0)&&fstat_(own.value,&st)
          &&within(st.a,before.sec,after.sec)&&within(st.m,before.sec,after.sec)
          &&within(st.c,before.sec,after.sec)&&equals(st.b,birth.sec,birth.nsec),24);
    CHECK(ok(call(10,P("/tmp/owned"),0,0,0),0)&&ok(call(124,own.value,0601,0,0),0)
          &&ok(call(139,own.value,P(explicit_),0,0),0)&&fstat_(own.value,&st)
          &&st.nlink==0&&st.mode==0100601&&equals(st.a,333,90123000),25);
    SAY("[tmp-meta] effective owner/sticky, chmod/fchmod, explicit and RTC touch, atomic invalid times PASS\n");
    done(27);
}

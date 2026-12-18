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
static int stat_(const char *s,struct stat64 *b,int mode){return ok(call(mode?340:338,P(s),P(b),0,0),0);}
static int read_eq(U fd,const char *want,U n){
    char got[32];
    if(n>sizeof(got)||!ok(call(3,fd,P(got),n,0),n))return 0;
    for(U i=0;i<n;++i)if(got[i]!=want[i])return 0;
    return 1;
}
static int open_eq(const char *s,const char *want,U n){
    struct Ret f=open_(s,0);
    return !f.carry&&read_eq(f.value,want,n)&&close_(f.value);
}
static struct Ret md(const char *s,U mode){return call(136,P(s),mode,0,0);}
static struct Ret rd(const char *s){return call(137,P(s),0,0,0);}
static struct Ret rn(const char *a,const char *b){return call(128,P(a),P(b),0,0);}
_Noreturn void probe(void){
    const U create=2|512|2048;
    CHECK(ok(md("/tmp/secret",0700),0)&&ok(md("/tmp/secret/child",0777),0)
          &&ok(call(181,20,0,0,0),0)&&ok(call(23,501,0,0,0),0),11);
    CHECK(err(open_("/tmp/secret/child",0),13)
          &&err(call(33,P("/tmp/secret/child"),0,0,0),13)
          &&err(md("/tmp/secret/new",0777),13)&&err(rd("/tmp/secret/child"),13),12);
    CHECK(ok(call(60,0027,0,0,0),022)&&ok(md("/tmp/a/",0777),0)
          &&ok(md("/tmp/b",0700),0)&&err(md("/tmp/a",0777),17),13);
    struct stat64 st;
    CHECK(stat_("/tmp/a",&st,0)&&st.mode==0040750&&st.uid==501&&st.gid==20&&st.nlink==2,14);
    struct Ret dir=open_("/tmp/a",0);
    CHECK(!dir.carry&&ok(call(475,dir.value,P("child"),0777,0),0)
          &&ok(md("/tmp/a/child/leaf",0700),0)&&err(rd("/tmp/a"),66)
          &&err(rm_("/tmp/a/child"),21),15);
    struct Ret data=open_("/tmp/a/child/leaf/data",create);
    CHECK(!data.carry&&ok(call(4,data.value,P("abc"),3,0),3)
          &&ok(link_("./data","/tmp/a/child/leaf/link"),0)
          &&open_eq("/tmp/a/child/leaf/link","abc",3)
          &&err(rd("/tmp/a/child/leaf/link"),20),16);
    CHECK(ok(call(12,P("/tmp/a/child/leaf"),0,0,0),0)&&err(rd("/tmp/a/child/leaf"),16)
          &&err(rn("/tmp/a","/tmp/a/child/leaf/down"),22)
          &&err(rn("/tmp/a","/tmp/b"),17)
          &&ok(rn("/tmp/a/child","/tmp/b/moved"),0),17);
    CHECK(open_eq("link","abc",3)&&open_eq("../leaf/link","abc",3)
          &&open_eq("/tmp/b/moved/leaf/link","abc",3)
          &&err(open_("/tmp/a/child/leaf/link",0),2)
          &&stat_("/tmp/a",&st,0)&&st.nlink==2,18);
    char listing[144];
    U base=0;
    struct Ret d2=open_("/tmp/b/moved",0);
    struct Ret n=call(196,d2.value,P(listing),sizeof(listing),P(&base));
    CHECK(!d2.carry&&!n.carry&&n.value>0&&n.value<=sizeof(listing)&&close_(d2.value),19);
    int seen=0;
    for(U off=0;off<n.value;){
        CHECK(n.value-off>=24,19);
        U reclen=(unsigned char)listing[off+16]|((U)(unsigned char)listing[off+17]<<8);
        U namlen=(unsigned char)listing[off+18]|((U)(unsigned char)listing[off+19]<<8);
        CHECK(reclen>=24&&reclen<=n.value-off&&namlen<reclen-21,19);
        const char *name=listing+off+21;
        if(namlen==4&&name[0]=='l'&&name[1]=='e'&&name[2]=='a'&&name[3]=='f')seen++;
        off+=reclen;
    }
    CHECK(seen==1,19);
    CHECK(ok(call(12,P("/tmp"),0,0,0),0)&&ok(rm_("/tmp/b/moved/leaf/link"),0)
          &&ok(rm_("/tmp/b/moved/leaf/data"),0)&&ok(rd("/tmp/b/moved/leaf"),0)
          &&ok(rd("/tmp/b/moved"),0)&&close_(data.value),20);
    CHECK(ok(call(472,(U)-2,P("a"),0x80,0),0)
          &&ok(call(339,dir.value,P(&st),0,0),0)&&st.nlink==0
          &&err(call(475,dir.value,P("reuse"),0777,0),2)
          &&err(call(13,dir.value,0,0,0),2)
          &&close_(dir.value)&&ok(md("/tmp/a",0777),0),21);
    CHECK(err(md("/no-stage-dir",0777),30)&&err(rd("/tmp"),16),22);
    SAY("[tmp-dir] nested directory, moved relative symlink, dirfd and DAC PASS\n");
    done(30);
}

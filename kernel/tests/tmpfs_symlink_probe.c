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
static struct Ret at(const char *dest,U dir,const char *name){return call(474,P(dest),dir,P(name),0);}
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
static int raw(const char *name,const char *want,U n){
    char buffer[32];
    if(n>=sizeof(buffer))return 0;
    for(U i=0;i<sizeof(buffer);++i)buffer[i]='!';
    if(!ok(call(58,P(name),P(buffer),n,0),n))return 0;
    for(U i=0;i<n;++i)if(buffer[i]!=want[i])return 0;
    return buffer[n]=='!';
}
_Noreturn void probe(void){
    const U create=2|512|2048, nofollow=256;
    CHECK(ok(link_("/staged.txt","/tmp/root-link"),0)
          &&ok(call(181,20,0,0,0),0)&&ok(call(23,501,0,0,0),0),11);
    CHECK(err(rm_("/tmp/root-link"),1)
          &&open_eq("/tmp/root-link","staged-data",11)
          &&err(open_("/tmp/root-link",1),30),12);
    struct Ret data=open_("/tmp/data",create), dir=open_("/tmp",0);
    CHECK(!data.carry&&!dir.carry&&ok(call(4,data.value,P("abc"),3,0),3),13);
    CHECK(ok(at("./data",dir.value,"rel"),0)
          &&ok(link_("/tmp/rel","/tmp/abs"),0)
          &&ok(link_("/tmp","/tmp/as-dir"),0)
          &&err(at("data",data.value,"bad"),20)
          &&err(at("data",(U)-99,"bad"),9)
          &&err(link_("data","/no-link-on-stage"),30)
          &&err(link_("","/tmp/empty-link"),2),14);
    CHECK(open_eq("/tmp/rel","abc",3)&&open_eq("/tmp/abs","abc",3)
          &&open_eq("/tmp/as-dir/rel","abc",3)
          &&raw("/tmp/rel","./da",4)&&raw("/tmp/rel","./data",6),15);
    char text[10]="!!!!!!!!";
    CHECK(ok(call(473,dir.value,P("rel"),P(text),sizeof(text)),6)
          &&text[0]=='.'&&text[5]=='a'&&text[6]=='!'
          &&err(call(473,data.value,P("rel"),P(text),sizeof(text)),20)
          &&ok(call(473,(U)-99,P("/tmp/rel"),P(text),sizeof(text)),6)
          &&err(call(58,P("/tmp/as-dir/"),P(text),sizeof(text),0),22)
          &&err(call(58,P("/tmp/rel"),1,6,0),14),16);
    struct stat64 st, link;
    CHECK(stat_("/tmp/rel",&link,1)&&link.mode==0120777&&link.size==6
          &&link.uid==501&&link.gid==20&&link.nlink==1
          &&stat_("/tmp/rel",&st,0)&&st.mode==0100644&&st.size==3&&st.ino!=link.ino
          &&err(open_("/tmp/rel",nofollow),62),17);
    CHECK(ok(link_("not-yet","/tmp/dangling"),0)
          &&raw("/tmp/dangling","not-yet",7)
          &&err(open_("/tmp/dangling",0),2)
          &&err(open_("/tmp/dangling",create),17)
          &&err(open_("/tmp/not-yet",0),2)
          &&err(open_("/tmp/dangling",2|512|nofollow),62),18);
    struct Ret real=open_("/tmp/dangling",2|512);
    CHECK(!real.carry&&ok(call(4,real.value,P("made"),4,0),4)&&close_(real.value)
          &&open_eq("/tmp/not-yet","made",4)&&raw("/tmp/dangling","not-yet",7),19);
    CHECK(ok(link_("../no-escape","/tmp/outside"),0)
          &&err(open_("/tmp/outside",2|512),2)&&err(open_("/no-escape",0),2)
          &&ok(link_("two","/tmp/one"),0)&&ok(link_("one","/tmp/two"),0)
          &&err(open_("/tmp/one",0),62)&&err(open_("/tmp/one",2|512),62)
          &&raw("/tmp/one","two",3),20);
    CHECK(ok(call(128,P("/tmp/rel"),P("/tmp/moved"),0,0),0)
          &&raw("/tmp/moved","./data",6)&&stat_("/tmp/moved",&st,1)&&st.ino==link.ino
          &&err(open_("/tmp/abs",0),2)&&open_eq("/tmp/moved","abc",3)
          &&ok(call(472,dir.value,P("moved"),0,0),0)
          &&err(open_("/tmp/moved",0),2)&&open_eq("/tmp/data","abc",3),21);
    CHECK(ok(rm_("/tmp/one"),0)&&raw("/tmp/two","one",3)
          &&err(open_("/tmp/two",0),2)&&ok(call(199,data.value,0,0,0),0)
          &&read_eq(data.value,"abc",3)&&close_(data.value)&&close_(dir.value),22);
    SAY("[tmp-link] real symlink/readlink/at, nofollow, loops, rename/unlink and no host escape PASS\n");
    done(30);
}

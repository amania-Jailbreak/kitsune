/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long W;
struct ret { W value, side; unsigned carry; };
static struct ret call(W n,W a,W b,W c,W d) {
    register W x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=d,x16 __asm__("x16")=n;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[carry],cs": "+r"(x0),"+r"(x1),[carry]"=&r"(carry)
        : "r"(x2),"r"(x3),"r"(x16):"cc","memory");
    return (struct ret){x0,x1,carry};
}
#define P(x) ((W)(x))
enum { WONLY=1, RDWR=2, APPEND=8, CREAT=512, TRUNC=1024, EXCL=2048 };
static _Noreturn void done(unsigned status){call(1,status,0,0,0);for (;;){}}
#define CHECK(p,n) do { if (!(p)) done(n); } while (0)
#define SAY(m) call(4,1,P(m),sizeof(m)-1,0)
static int ok(struct ret r,W n){return !r.carry&&r.value==n;}
static int err(struct ret r,W n){return r.carry&&r.value==n;}
static struct ret open_(const char *s,W flags,W mode){return call(5,P(s),flags,mode,0);}
static struct ret write_(W fd,const void *p,W n){return call(4,fd,P(p),n,0);}
static struct ret seek(W fd,W off,W where){return call(199,fd,off,where,0);}
static int closes(W fd){return ok(call(6,fd,0,0,0),0);}
static int remove_(const char *name){return ok(call(10,P(name),0,0,0),0);}
static struct ret move_(const char *old,const char *new){return call(128,P(old),P(new),0,0);}
struct stat64 {unsigned dev;unsigned short mode,links;W ino;unsigned uid,gid,rdev,pad;W date[8],size,rest[9];};
static int fstat_(W fd,struct stat64 *b){return ok(call(339,fd,P(b),0,0),0);}
static int stat_(const char *s,struct stat64 *b){return ok(call(338,P(s),P(b),0,0),0);}
static int bytes(W fd,const char *expected,W n){
    unsigned char got[32];
    if(n>sizeof(got)||!ok(call(3,fd,P(got),n,0),n))return 0;
    for(W i=0;i<n;++i)if(got[i]!=(unsigned char)expected[i])return 0;
    return 1;
}
static char large[4097];
_Noreturn void probe(void) {
#ifdef TMPFS_OFF_TEST
    struct ret legacy=open_("/tmp/old",0,0);
    CHECK(!legacy.carry&&bytes(legacy.value,"original-stage-data",19)&&closes(legacy.value),41);
    CHECK(err(open_("/tmp/new",RDWR|CREAT,0600),2),42);
    SAY("[tmpfs-off] staged /tmp alias and read-only behavior unchanged PASS\n");
    done(26);
#endif
    struct ret r=open_("/tmp/root-owned",RDWR|CREAT|EXCL,0600);
    CHECK(!r.carry&&ok(write_(r.value,"ROOT",4),4)&&closes(r.value),11);
    CHECK(ok(call(181,20,0,0,0),0)&&ok(call(23,501,0,0,0),0)&&ok(call(60,027,0,0,0),022),12);
    CHECK(err(open_("/tmp/root-owned",0,0),13)
          &&err(call(10,P("/tmp/root-owned"),0,0,0),1),13);
    struct ret dir=open_("/tmp",0,0);
    CHECK(!dir.carry,14);
    r=call(463,dir.value,P("new"),RDWR|CREAT|EXCL,0666);
    CHECK(!r.carry,15);
    const W fd=r.value;
    struct stat64 st;
    CHECK(fstat_(fd,&st)&&st.uid==501&&st.gid==20&&st.mode==0100640&&st.links==1&&st.size==0,16);
    const W ino=st.ino;
    CHECK(err(open_("/tmp/new",WONLY|CREAT|EXCL,0777),17)&&ok(write_(fd,"abc",3),3)
          &&err(write_(fd,(void*)1,1),14)&&ok(seek(fd,0,1),3)
          &&err(write_(fd,large,sizeof(large)),27)&&ok(seek(fd,0,1),3)
          &&fstat_(fd,&st)&&st.size==3,17);
    CHECK(ok(seek(fd,5,0),5)&&ok(write_(fd,"Z",1),1)
          &&ok(seek(fd,0,0),0)&&bytes(fd,"abc\0\0Z",6),18);
    struct ret dup=call(41,fd,0,0,0);
    CHECK(!dup.carry&&ok(seek(dup.value,1,0),1)&&bytes(fd,"b",1)
          &&ok(seek(dup.value,0,1),2),19);
    struct ret append=open_("/tmp/new",WONLY|APPEND,0);
    CHECK(!append.carry&&ok(seek(append.value,0,0),0)
          &&ok(write_(append.value,"!",1),1)&&ok(seek(append.value,0,1),7)
          &&err(call(3,append.value,P(large),1,0),9)&&closes(append.value),20);
    struct ret ro=open_("/tmp/new",0,0);
    CHECK(!ro.carry&&err(write_(ro.value,"x",1),9)&&closes(ro.value),21);
    CHECK(ok(call(201,fd,2,0,0),0)&&fstat_(fd,&st)&&st.size==2
          &&ok(seek(fd,0,1),2)&&ok(call(200,P("/tmp/new"),4,0,0),0)
          &&ok(seek(fd,0,0),0)&&bytes(fd,"ab\0\0",4),22);
    CHECK(err(call(201,fd,4097,0,0),27)&&err(call(201,fd,(W)-1,0,0),22)
          &&ok(seek(fd,0,1),4)&&fstat_(fd,&st)&&st.size==4,23);
    CHECK(ok(move_("/tmp/new","/tmp/moved"),0)&&err(open_("/tmp/new",0,0),2)
          &&stat_("/tmp/moved",&st)&&st.ino==ino&&ok(seek(fd,0,1),4)
          &&err(move_("/tmp/moved","/outside"),18),24);
    struct ret collision=open_("/tmp/collision",RDWR|CREAT|EXCL,0600);
    CHECK(!collision.carry&&closes(collision.value)
          &&err(move_("/tmp/moved","/tmp/collision"),17)
          &&stat_("/tmp/moved",&st)&&st.ino==ino&&remove_("/tmp/collision"),25);
    CHECK(remove_("/tmp/moved")&&fstat_(fd,&st)&&st.ino==ino&&st.links==0
          &&err(open_("/tmp/moved",0,0),2)&&ok(seek(dup.value,0,0),0)
          &&closes(fd)&&bytes(dup.value,"ab\0\0",4),26);
    struct ret replacement=open_("/tmp/moved",RDWR|CREAT|EXCL,0600);
    CHECK(!replacement.carry&&fstat_(replacement.value,&st)&&st.ino!=ino
          &&ok(write_(replacement.value,"new",3),3)&&closes(replacement.value),27);
    CHECK(ok(seek(dup.value,0,0),0)&&bytes(dup.value,"ab",2)&&closes(dup.value),28);
    r=open_("/tmp/moved",WONLY|TRUNC,0);
    CHECK(!r.carry&&closes(r.value)&&stat_("/tmp/moved",&st)&&st.size==0
          &&err(open_("/tmp/../no-escape",WONLY|CREAT,0600),2)
          &&err(open_("/no-escape",0,0),2)
          &&err(open_("/tmp/moved/../no-escape",WONLY|CREAT,0600),20),29);
    char n[]="/tmp/s0";
    for(unsigned i=0;i<14;++i){
        n[6]=(char)('A'+i);
        r=open_(n,WONLY|CREAT|EXCL,0600);
        CHECK(!r.carry&&closes(r.value),30);
    }
    CHECK(err(open_("/tmp/exhausted",RDWR|CREAT|EXCL,0600),28)
          &&err(open_("/tmp/exhausted",0,0),2)
          &&stat_("/tmp/moved",&st)&&st.size==0,31);
    n[6]='A';
    CHECK(remove_(n),32);
    r=open_("/tmp/exhausted",RDWR|CREAT|EXCL,0600);
    CHECK(!r.carry&&closes(r.value),33);
    n[6]='B';CHECK(remove_(n),34);
    r=open_("/tmp/moved",RDWR,0);CHECK(!r.carry&&ok(write_(r.value,"keep",4),4),35);
    W fds[64];unsigned held=0;
    for (;held<64;++held) {
        struct ret copy=call(41,dir.value,0,0,0);
        if (err(copy,24)) break;
        CHECK(!copy.carry,36);fds[held]=copy.value;
    }
    CHECK(held<64 && err(open_("/tmp/failed-fd",RDWR|CREAT|EXCL,0600),24)
          &&err(open_("/tmp/moved",WONLY|TRUNC,0),24)
          &&ok(seek(r.value,0,0),0)&&bytes(r.value,"keep",4),37);
    for (unsigned i=0;i<held;++i) CHECK(closes(fds[i]),38);
    CHECK(err(open_("/tmp/failed-fd",0,0),2)&&closes(r.value)&&closes(dir.value),39);
    SAY("[tmpfs] real create/read/write/rename/truncate/unlink, DAC and atomic exhaustion PASS\n");
    done(23);
}

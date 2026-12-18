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
static struct Ret rm_(const char *name){return call(10,P(name),0,0,0);}
static int close_(U f){return ok(call(6,f,0,0,0),0);}
struct stat64 {unsigned dev;unsigned short mode,nlink;U ino;unsigned uid,gid,rdev,pad;U dt[8],size,rest[9];};
enum { BLOCK=4096, MAX=32*BLOCK, BOTTLE_SIZE=55004, CREATE=2|512|2048 };
static char source[MAX], out[MAX];
static unsigned char pattern(U i){return (unsigned char)((i*17+(i>>8)*61+7)^((i>>4)*13));}
static int seek_(U fd,U pos){return ok(call(199,fd,pos,0,0),pos);}
static int write_(U fd,U count){return ok(call(4,fd,P(source),count,0),count);}
static int read_(U fd,U count){return ok(call(3,fd,P(out),count,0),count);}
static struct Ret truncate_(U fd,U count){return call(201,fd,count,0,0);}
static int metadata(U fd,U length,U blocks){
    struct stat64 s;
    return ok(call(339,fd,P(&s),0,0),0)&&s.size==length&&s.rest[0]==blocks;
}
_Noreturn void probe(void){
    for(U i=0;i<MAX;i++)source[i]=(char)pattern(i);
    CHECK(ok(call(136,P("/tmp/brew-cache"),0700,0,0),0),11);
    struct Ret a=open_("/tmp/brew-cache/archive",CREATE);
    CHECK(!a.carry&&write_(a.value,BOTTLE_SIZE)&&metadata(a.value,BOTTLE_SIZE,112)&&close_(a.value),12);
    a=open_("/tmp/brew-cache/archive",2);
    CHECK(!a.carry&&read_(a.value,BOTTLE_SIZE),13);
    for(U i=0;i<BOTTLE_SIZE;i++)CHECK(out[i]==source[i],14);
    CHECK(ok(call(3,a.value,P(out),1,0),0),14);
    SAY("[tmp-large] 55004 bytes wrote, reopened and matched byte-for-byte\n");
    CHECK(ok(truncate_(a.value,4500),0)&&metadata(a.value,4500,16)
          &&ok(truncate_(a.value,60000),0)&&metadata(a.value,60000,16)
          &&seek_(a.value,4499)&&read_(a.value,5500)&&out[0]==source[4499],15);
    for(U i=1;i<5500;i++)CHECK(out[i]==0,16);
    CHECK(seek_(a.value,3*BLOCK+17)&&write_(a.value,6)
          &&metadata(a.value,60000,24)&&seek_(a.value,3*BLOCK+16)&&read_(a.value,8),17);
    CHECK(out[0]==0&&out[7]==0,17);
    for(U i=0;i<6;i++)CHECK(out[i+1]==source[i],17);
    CHECK(ok(truncate_(a.value,0),0)&&metadata(a.value,0,0)
          &&seek_(a.value,0)&&write_(a.value,31*BLOCK),18);
    struct Ret b=open_("/tmp/b",CREATE),c=open_("/tmp/c",CREATE);
    CHECK(!b.carry&&!c.carry&&write_(b.value,MAX)&&write_(c.value,BLOCK)
          &&ok(rm_("/tmp/b"),0)&&err(open_("/tmp/b",0),2)
          &&seek_(b.value,MAX-1)&&read_(b.value,1)&&out[0]==source[MAX-1],19);
    CHECK(seek_(a.value,31*BLOCK-9)
          &&err(call(4,a.value,1,40,0),14)&&err(call(4,a.value,P(source),40,0),28)
          &&ok(call(199,a.value,0,1,0),31*BLOCK-9)
          &&metadata(a.value,31*BLOCK,248)&&read_(a.value,9),20);
    for(U i=0;i<9;i++)CHECK(out[i]==source[31*BLOCK-9+i],21);
    CHECK(close_(b.value)&&seek_(a.value,31*BLOCK-9)&&write_(a.value,40)
          &&metadata(a.value,31*BLOCK+31,256)&&seek_(a.value,31*BLOCK-9)&&read_(a.value,40),22);
    for(U i=0;i<40;i++)CHECK(out[i]==source[i],23);
    CHECK(seek_(a.value,MAX)&&err(call(4,a.value,P(source),1,0),27)
          &&err(truncate_(a.value,MAX+1),27)
          &&ok(call(199,a.value,0,1,0),MAX)&&metadata(a.value,31*BLOCK+31,256),24);
    CHECK(ok(truncate_(c.value,0),0)&&seek_(c.value,BLOCK+2)&&write_(c.value,1)
          &&seek_(c.value,BLOCK)&&read_(c.value,3)&&out[0]==0&&out[1]==0&&out[2]==source[0],25);
    CHECK(close_(a.value)&&close_(c.value),26);
    SAY("[tmp-large] sparse zero-fill, bounds, atomic failure and block reclamation PASS\n");
    done(30);
}

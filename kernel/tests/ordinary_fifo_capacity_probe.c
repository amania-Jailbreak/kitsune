// SPDX-License-Identifier: MIT OR Apache-2.0
// Pipe and process-capacity checks on the real Darwin syscall ABI.
typedef unsigned long U;
typedef struct { U a,b; unsigned err; } R;
static R call(U trap,U a,U b,U c) {
    register U x0 __asm__("x0")=a, x1 __asm__("x1")=b, x2 __asm__("x2")=c;
    register U x3 __asm__("x3")=0, x16 __asm__("x16")=trap;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[e],cs":"+r"(x0),"+r"(x1),[e]"=&r"(carry):"r"(x2),"r"(x3),"r"(x16):"cc","memory");
    return (R){x0,x1,carry};
}
static int ok(R r,U result) { return !r.err && r.a==result; }
static int err(R r,U result) { return r.err && r.a==result; }
__attribute__((noreturn)) static void finish(U n) { call(1,n,0,0); for(;;){} }
#define CHECK(x,n) do { if(!(x)) finish(n); } while(0)
static void message(const char *s,U n) { call(4,1,(U)s,n); }
#define SAY(x) message(x,sizeof(x)-1)
#ifdef ORDINARY
static volatile U marker=0x917536UL;
#endif
__attribute__((noreturn)) void probe(void) {
#ifdef ORDINARY
    enum { PIPES=8, KIDS=3 };
#else
    enum { PIPES=4, KIDS=2 };
#endif
    U lim[2];
    CHECK(ok(call(194,7,(U)lim,0),0)&&lim[0]==KIDS+1&&lim[1]==KIDS+1,11);
    R pipes[PIPES];
    for(U i=0;i<PIPES;++i) {
        pipes[i]=call(42,0,0,0);
        CHECK(!pipes[i].err && pipes[i].a!=pipes[i].b,12);
        for(U j=0;j<i;++j) CHECK(pipes[j].a!=pipes[i].a && pipes[j].b!=pipes[i].b,13);
        unsigned char byte=(unsigned char)(i+1);
        CHECK(ok(call(4,pipes[i].b,(U)&byte,1),1),14);
    }
    CHECK(err(call(42,0,0,0),23),15); // ENFILE, not an overwritten existing pipe.
    R dup=call(41,pipes[0].b,0,0);
    CHECK(!dup.err && ok(call(6,pipes[0].b,0,0),0),16);
    CHECK(err(call(42,0,0,0),23),17); // Last writer reference still retains its FIFO.
    CHECK(ok(call(6,dup.a,0,0),0),18);
    for(U i=0;i<PIPES;++i) {
        if(i) CHECK(ok(call(6,pipes[i].b,0,0),0),19);
        unsigned char byte=0;
        CHECK(ok(call(3,pipes[i].a,(U)&byte,1),1)&&byte==i+1,20);
        CHECK(ok(call(3,pipes[i].a,(U)&byte,1),0),21); // EOF after closing all writer references.
    }
    CHECK(err(call(42,0,0,0),23),22); // Reader references also retain each FIFO.
    for(U i=0;i<PIPES;++i) CHECK(ok(call(6,pipes[i].a,0,0),0),24);
    R recycled=call(42,0,0,0);
    CHECK(!recycled.err && ok(call(6,recycled.b,0,0),0),25);
    unsigned char byte=0xcc;
    CHECK(ok(call(3,recycled.a,(U)&byte,1),0)&&byte==0xcc,26);
    CHECK(ok(call(6,recycled.a,0,0),0),27);
    SAY("FIFO CAP EOF ISOLATION PASS\n");
#ifdef ORDINARY
    U pids[KIDS];
    for(U i=0;i<KIDS;++i) {
        R kid=call(2,0,0,0);
        CHECK(!kid.err,30);
        if(kid.b) {
            CHECK(marker==0x917536UL,31);
            marker=i;
            finish(40+i);
        }
        pids[i]=kid.a;
        for(U j=0;j<i;++j) CHECK(pids[i]!=pids[j],32);
    }
    CHECK(err(call(2,0,0,0),35),33);
    for(U i=0;i<KIDS;++i) {
        unsigned word=0;
        CHECK(ok(call(7,pids[i],(U)&word,0),pids[i])&&word==(40+i)*256,34);
    }
    CHECK(marker==0x917536UL,36);
    SAY("THREE CHILD WAIT CAP PASS\n");
#endif
    finish(0);
}

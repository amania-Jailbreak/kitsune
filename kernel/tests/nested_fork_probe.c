/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long U;
struct ret { U val, side; unsigned carry; };
static struct ret call(U n,U a,U b,U c,U d) {
    register U x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,
               x3 __asm__("x3")=d,x16 __asm__("x16")=n;
    unsigned cf;
    __asm__ volatile("svc #0x80\n\tcset %w[f],cs": "+r"(x0),"+r"(x1),[f]"=&r"(cf)
        : "r"(x2),"r"(x3),"r"(x16):"cc","memory");
    return (struct ret){x0,x1,cf};
}
#define P(x) ((U)(x))
static _Noreturn void done(unsigned status){call(1,status,0,0,0);for (;;){}}
#define CHECK(p,n) do { if (!(p)) done(n); } while (0)
#define SAY(m) call(4,1,P(m),sizeof(m)-1,0)
static int ok(struct ret r,U val){return !r.carry&&r.val==val;}
static int err(struct ret r,U val){return r.carry&&r.val==val;}
static U pid(void){return call(20,0,0,0,0).val;}
static U ppid(void){return call(39,0,0,0,0).val;}
static U tls(void){U x;__asm__ volatile("mrs %0,tpidr_el0":"=r"(x));return x;}
static U tick(void){U x;__asm__ volatile("isb\n\tmrs %0,cntpct_el0":"=r"(x));return x;}
static U freq(void){U x;__asm__ volatile("mrs %0,cntfrq_el0":"=r"(x));return x;}
static void set_tls(U x){__asm__ volatile("msr tpidr_el0,%0"::"r"(x):"memory");}
static volatile unsigned sigs;
static volatile U private_word;
static void handler(U signo){CHECK(signo==20,90);++sigs;}
static _Noreturn void tramp(void (*f)(U),U style,U sig,void *info,void *ctx,U token){
    CHECK(f==handler&&style==1&&info&&ctx,91);
    f(sig);
    call(184,P(ctx),style,token,0);
    done(92);
}
static int credentials(void){
    return ok(call(24,0,0,0,0),501)&&ok(call(25,0,0,0,0),501)
        &&ok(call(47,0,0,0,0),20)&&ok(call(43,0,0,0,0),20)
        &&err(call(23,0,0,0,0),1);
}
_Noreturn void probe(void) {
    CHECK(pid()==101&&ppid()==100,11);
    struct { U h,t; unsigned mask,flags; } action={P(handler),P(tramp),0,0};
    CHECK(ok(call(46,20,P(&action),0,0),0),12);
    struct ret ready=call(42,0,0,0,0), data=call(42,0,0,0,0);
    CHECK(!ready.carry&&!data.carry,14);
    private_word=101; set_tls(101);
    struct ret child=call(2,0,0,0,0);
    CHECK(ok(child,102),15);
    if (child.side) {
        CHECK(pid()==102&&ppid()==101&&private_word==101&&tls()==101
              &&ok(call(25,0,0,0,0),0),21);
        CHECK(ok(call(181,20,0,0,0),0)&&ok(call(23,501,0,0,0),0)&&credentials(),13);
        private_word=102; set_tls(102);
        struct ret grand=call(2,0,0,0,0);
        CHECK(ok(grand,103),22);
        if (grand.side) {
            CHECK(pid()==103&&ppid()==102&&private_word==102&&tls()==102
                  &&credentials()&&!sigs,31);
            private_word=103; set_tls(103);
            CHECK(err(call(2,0,0,0,0),35)&&err(call(7,(U)-1,0,1,0),10),32);
            CHECK(call((U)-90,tick()+freq()/4,0,0,0).val==0,34);
            CHECK(ok(call(4,data.side,P("G"),1,0),1),33);
            done(37);
        }
        unsigned code=123;
        CHECK(ok(call(7,103,P(&code),1,0),0)&&code==123,24);
        CHECK(ok(call(4,ready.side,P("R"),1,0),1),23);
        CHECK(err(call(7,103,1,0,0),14)&&sigs==1,25);
        CHECK(ok(call(7,103,P(&code),1,0),103)&&code==0x2500&&sigs==1,28);
        char b=0;
        CHECK(ok(call(3,data.val,P(&b),1,0),1)&&b=='G',26);
        CHECK(private_word==102&&tls()==102&&pid()==102&&ppid()==101&&credentials()
              &&err(call(7,103,0,1,0),10),27);
        SAY("[nested-fork] middle owns grandchild wait, SIGCHLD, FD and credentials PASS\n");
        done(41);
    }
    CHECK(ok(call(181,20,0,0,0),0)&&ok(call(23,501,0,0,0),0)&&credentials(),56);
    // This direct child has not run and is still UID0. Ownership permits
    // waiting but does not grant permission to signal across credentials.
    CHECK(err(call(37,102,0,0,0),1),57);
    CHECK(ok(call(6,ready.side,0,0,0),0),16);
    char b=0;
    CHECK(ok(call(3,ready.val,P(&b),1,0),1)&&b=='R',17);
    CHECK(err(call(7,103,0,1,0),10)&&!sigs&&ok(call(37,102,0,0,0),0),18);
    unsigned code=0;
    CHECK(ok(call(7,102,P(&code),0,0),102)&&code==0x2900&&sigs==1,19);
    CHECK(private_word==101&&tls()==101&&credentials(),20);
    SAY("[nested-fork] root cannot reap grandchild; isolated three-task tree PASS\n");
    struct ret orphan_parent=call(2,0,0,0,0);
    CHECK(ok(orphan_parent,104),51);
    if (orphan_parent.side) {
        struct ret orphan=call(2,0,0,0,0);
        CHECK(ok(orphan,105),52);
        if (orphan.side) {
            CHECK(pid()==105&&ppid()==101&&credentials(),53);
            done(39);
        }
        done(42);
    }
    CHECK(ok(call(7,104,P(&code),0,0),104)&&code==0x2a00,54);
    CHECK(ok(call(7,105,P(&code),0,0),105)&&code==0x2700&&sigs==3,55);
    SAY("[nested-fork] supervisor adopted and reaped orphan PASS\n");
    done(23);
}

/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long U;
struct Ret { U value, fork_side; unsigned carry; };
static struct Ret svc(U n,U a,U b,U c,U d) {
    register U x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,
               x3 __asm__("x3")=d,x16 __asm__("x16")=n;
    unsigned cf;
    __asm__ volatile("svc #0x80\n\tcset %w[f],cs": "+r"(x0),"+r"(x1),[f]"=&r"(cf)
                        : "r"(x2),"r"(x3),"r"(x16):"cc","memory");
    return (struct Ret){x0,x1,cf};
}
#define P(x) ((U)(x))
static int ok(struct Ret r,U v){return !r.carry&&r.value==v;}
static int err(struct Ret r,U v){return r.carry&&r.value==v;}
__attribute__((noreturn)) static void exit_(U n){svc(1,n,0,0,0);for(;;){}}
static U tick(void){U n;__asm__ volatile("isb\n\tmrs %0,cntpct_el0":"=r"(n));return n;}
static U freq(void){U n;__asm__ volatile("mrs %0,cntfrq_el0":"=r"(n));return n;}
typedef struct { long sec; int usec; unsigned pad; } Timeval;
typedef struct { Timeval user,sys; U reserved[14]; } Usage;
_Static_assert(sizeof(Usage)==144,"Darwin LP64");
static U us(Timeval t){return t.sec*1000000+t.usec;}
static int zero(volatile const Usage *u){
    volatile const unsigned char *b=(volatile const unsigned char *)u;
    for (unsigned i=0;i<sizeof(*u);++i)if(b[i])return 0;
    return 1;
}
static int equal(volatile const Usage *x,volatile const Usage *y){
    volatile const unsigned char *a=(volatile const unsigned char *)x,*b=(volatile const unsigned char *)y;
    for(unsigned i=0;i<sizeof(*x);++i)if(a[i]!=b[i])return 0;
    return 1;
}
#define WAIT_EVENTS (2|16)
static volatile unsigned delivered;
static void handle(U sig){if(sig!=20&&sig!=30)exit_(70);delivered++;}
__attribute__((noreturn)) static void tramp(void(*f)(U),U style,U sig,void*info,void*ctx,U token){
    if(f!=handle||style!=1||!info||!ctx)exit_(71);
    f(sig);svc(184,P(ctx),style,token,0);exit_(72);
}
__attribute__((noreturn)) void probe(void){
    struct {U h,t;unsigned mask,flags;} action={P(handle),P(tramp),0,0};
    unsigned mask=1u<<19,pending=0;
    if(!ok(svc(46,20,P(&action),0,0),0)||!ok(svc(48,1,P(&mask),0,0),0))exit_(73);
    unsigned childmask=1u<<29, prev;
    if(!ok(svc(46,30,P(&action),0,0),0)||!ok(svc(48,1,P(&childmask),0,0),0))exit_(78);
    volatile Usage u,aggregate;
    volatile unsigned status=0x1234;
    if(!ok(svc(117,(U)-1,P(&aggregate),0,0),0)||!zero(&aggregate))exit_(51);
    struct Ret f=svc(2,0,0,0,0);
    if(!ok(f,102))exit_(52);
    if(f.fork_side){
        if(!ok(svc(48,0,0,P(&prev),0),0)||prev!=(mask|childmask)||
            !ok(svc(37,102,30,0,0),0)||delivered||!ok(svc(52,P(&pending),0,0,0),0)||pending!=childmask||
            !ok(svc(48,2,P(&childmask),0,0),0)||delivered!=1)exit_(79);
        U hz=freq(), start=tick();
        if(!hz)exit_(61);
        while(tick()-start<hz/40){}
        if(svc((U)-90,tick()+hz/3,0,0,0).value)exit_(62);
        if(!ok(svc(20,0,0,0,0),102))exit_(63);
        exit_(42);
    }
    for(unsigned i=0;i<sizeof(u);++i)((volatile unsigned char*)&u)[i]=0x55;
    if(!ok(svc(7,(U)-1,P(&status),WAIT_EVENTS|1,P(&u)),0)||status!=0x1234||
       ((volatile unsigned char*)&u)[0]!=0x55)exit_(53);
    const U before=tick();
    if(!err(svc(111,0,0,0,0),4)||delivered!=1||status!=0x1234||
       tick()-before<freq()/3||!ok(svc(48,0,0,P(&pending),0),0)||pending!=(mask|childmask))exit_(54);
    if(!err(svc(7,(U)-1,P(&status),WAIT_EVENTS,1),14)||status!=0x1234)exit_(77);
    if(!ok(svc(117,(U)-1,P(&aggregate),0,0),0)||!zero(&aggregate))exit_(55);
    if(!err(svc(7,(U)-1,1,WAIT_EVENTS,P(&u)),14)||
       ((volatile unsigned char*)&u)[0]!=0x55||((volatile unsigned char*)&u)[143]!=0x55)exit_(56);
    if(!ok(svc(7,(U)-1,P(&status),WAIT_EVENTS|1,P(&u)),102)||status!=0x2a00||
       us(u.user)<20000||us(u.user)>200000||us(u.sys)==0||us(u.sys)>100000)exit_(57);
    if(!ok(svc(117,(U)-1,P(&aggregate),0,0),0)||!equal(&aggregate,&u))exit_(58);
    if(!err(svc(7,(U)-1,P(&status),WAIT_EVENTS|1,P(&u)),10))exit_(59);
    action.h=1;action.t=0;
    if(!ok(svc(46,20,P(&action),0,0),0))exit_(75);
    f=svc(2,0,0,0,0);
    if(!ok(f,103)||f.fork_side||!ok(svc(37,103,15,0,0),0)||
       !ok(svc(7,103,P(&status),WAIT_EVENTS,P(&u)),103)||status!=15||!zero(&u))exit_(60);
    if(delivered!=1||!ok(svc(52,P(&pending),0,0,0),0)||pending)exit_(76);
    static const char msg[]="[child-signal] PASS inherited mask, private child pending/handler and parent SIGCHLD\n";
    svc(4,1,P(msg),sizeof(msg)-1,0);exit_(0);
}

/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long W;
struct Result { W value, side; unsigned carry; };
static struct Result call(W n,W a,W b,W c,W d) {
    register W x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,
               x3 __asm__("x3")=d,x16 __asm__("x16")=n;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[carry],cs"
        : "+r"(x0),"+r"(x1),[carry]"=&r"(carry)
        : "r"(x2),"r"(x3),"r"(x16):"cc","memory");
    return (struct Result){x0,x1,carry};
}
#define P(p) ((W)(p))
static _Noreturn void leave(unsigned code){call(1,code,0,0,0);for (;;){}}
#define CHECK(pred,code) do { if (!(pred)) leave(code); } while (0)
#define SAY(msg) call(4,1,P(msg),sizeof(msg)-1,0)
static int ok(struct Result r,W n){return !r.carry&&r.value==n;}
static int err(struct Result r,W e){return r.carry&&r.value==e;}
static W tls(void){W x;__asm__ volatile("mrs %0,tpidr_el0":"=r"(x));return x;}
#define TARGET "/usr/bin/owner-replacement"
struct Action { W handler,trampoline; unsigned mask,flags; };
struct Old { W handler; unsigned mask,flags; };
static int identity(W uid,W gid){
    return ok(call(20,0,0,0,0),101) && ok(call(39,0,0,0,0),100)
        && ok(call(24,0,0,0,0),uid) && ok(call(25,0,0,0,0),uid)
        && ok(call(47,0,0,0,0),gid) && ok(call(43,0,0,0,0),gid);
}
#ifdef KITSUNE_CHECK_CREDENTIALS
#define GUEST_UID 501
#define GUEST_GID 20
#define LOCK "/private/etc/.accounts.lock"
static int cannot_regain_or_open_lock(void) {
    return err(call(23,0,0,0,0),1) && err(call(183,0,0,0,0),1)
        && err(call(181,0,0,0,0),1) && err(call(182,0,0,0,0),1)
        && err(call(5,P(LOCK),0,0,0),13)
        && err(call(5,P(LOCK),1,0,0),13)
        && err(call(33,P(LOCK),4,0,0),13);
}
#else
#define GUEST_UID 0
#define GUEST_GID 0
#endif

#ifdef REPLACEMENT
static int eq(const char *a,const char *b){while (*a&&*a==*b){++a;++b;}return *a==*b;}
_Noreturn void probe(W argc,const char **argv,const char **env){
    CHECK(identity(GUEST_UID,GUEST_GID)&&tls()==0&&argc==2&&eq(argv[0],TARGET)&&eq(argv[1],"owner-live")
          &&!argv[2]&&eq(env[0],"EXEC=owner")&&!env[1],41);
#ifdef KITSUNE_CHECK_CREDENTIALS
    CHECK(cannot_regain_or_open_lock(),46);
    SAY("[owner-exec] exec kept dropped UID/GID and denied root and account lock PASS\n");
#endif
    struct Old caught, ignored;
    unsigned mask=0, pending=0;
    CHECK(ok(call(46,30,0,P(&caught),0),0)&&!caught.handler
          &&ok(call(46,31,0,P(&ignored),0),0)&&ignored.handler==1
          &&ok(call(48,0,0,P(&mask),0),0)&&mask==1u<<29
          &&ok(call(52,P(&pending),0,0,0),0)&&pending==mask,42);
    unsigned char byte=0;
    CHECK(ok(call(3,3,P(&byte),1,0),1)&&byte=='B'
          &&err(call(3,4,P(&byte),1,0),9),43);
    struct Result f=call(5,P("owner-data"),0,0,0);
    CHECK(ok(f,4)&&ok(call(3,4,P(&byte),1,0),1)&&byte=='A',44);
    unsigned word=0;
    CHECK(ok(call(7,102,P(&word),0,0),102)&&word==0x2900,45);
    SAY("[owner-exec] same PID, cwd, fd offset, CLOEXEC, signals, child and vectors PASS\n");
    leave(23);
}
#else
static volatile W private_word;
static void stale_handler(void) { leave(50); }
_Noreturn void probe(void){
    CHECK(identity(0,0)&&ok(call(12,P("/usr"),0,0,0),0),11);
    CHECK(ok(call(5,P("owner-data"),0,0,0),3)
          &&ok(call(5,P("owner-data"),0,0,0),4)&&ok(call(92,4,2,1,0),0),12);
    unsigned char byte=0;
    CHECK(ok(call(3,3,P(&byte),1,0),1)&&byte=='A',13);
#ifdef KITSUNE_CHECK_CREDENTIALS
    CHECK(ok(call(5,P(LOCK),0,0,0),5)
          &&ok(call(3,5,P(&byte),1,0),1)&&byte=='L'
          &&ok(call(6,5,0,0,0),0),25);
    CHECK(ok(call(181,GUEST_GID,0,0,0),0)&&ok(call(23,GUEST_UID,0,0,0),0)
          &&identity(GUEST_UID,GUEST_GID)&&cannot_regain_or_open_lock(),26);
#endif
    struct Action caught={P(stale_handler),P(stale_handler),0,0}, ignored={1,0,0,0};
    unsigned block=1u<<29;
    CHECK(ok(call(46,30,P(&caught),0,0),0)&&ok(call(46,31,P(&ignored),0,0),0)
          &&ok(call(48,1,P(&block),0,0),0)&&ok(call(37,101,30,0,0),0),14);
    private_word=0x477275626279;
    W tag=0x83512; __asm__ volatile("msr tpidr_el0,%0"::"r"(tag):"memory");
    const char *args[]={TARGET,"owner-live",0}, *env[]={"EXEC=owner",0};
    CHECK(err(call(59,P("/usr/bin/missing"),P(args),P(env),0),2),15);
    CHECK(err(call(59,P("/usr/bin/bad-entry"),P(args),P(env),0),8),16);
    struct Old old; unsigned pend=0;
    CHECK(tls()==tag && private_word==0x477275626279
          &&ok(call(46,30,0,P(&old),0),0)&&old.handler==P(stale_handler)
          &&ok(call(52,P(&pend),0,0,0),0)&&pend==block
          &&ok(call(3,4,P(&byte),1,0),1)&&byte=='A',17);
#ifdef KITSUNE_CHECK_CREDENTIALS
    CHECK(identity(GUEST_UID,GUEST_GID)&&cannot_regain_or_open_lock(),27);
    SAY("[owner-exec] late rollback kept dropped UID/GID and denied account lock PASS\n");
#endif
    SAY("[owner-exec] late reject kept old VM, TLS, signals and CLOEXEC fd PASS\n");
    struct Result child=call(2,0,0,0,0);
    CHECK(ok(child,102),18);
    if (child.side) {
        CHECK(ok(call(20,0,0,0,0),102)&&tls()==tag&&private_word==0x477275626279,19);
        leave(41);
    }
    call(59,P(TARGET),P(args),P(env),0);
    leave(20);
}
#endif

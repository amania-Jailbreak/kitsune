/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long W;
struct ret { W value, side; unsigned carry; };
static struct ret call(W n,W a,W b,W c,W d) {
    register W x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=d,x16 __asm__("x16")=n;
    unsigned cf;
    __asm__ volatile("svc #0x80\n\tcset %w[cf],cs": "+r"(x0),"+r"(x1),[cf]"=&r"(cf)
      : "r"(x2),"r"(x3),"r"(x16):"cc","memory");
    return (struct ret){x0,x1,cf};
}
#define P(x) ((W)(x))
static _Noreturn void done(unsigned code){call(1,code,0,0,0);for (;;){}}
#define CHECK(p,n) do { if (!(p)) done(n); } while (0)
#define SAY(m) call(4,1,P(m),sizeof(m)-1,0)
static int ok(struct ret r,W n){return !r.carry&&r.value==n;}
static const char *const env[]={"FOO=from-real-guest=cut","EMPTY=","SECOND=blue",0};
static unsigned trials;
static void run(const char *const *args,const char *expect,W wanted,unsigned status,unsigned mode) {
    unsigned failure=30+trials++;
    struct ret pipe=call(42,0,0,0,0);
    CHECK(!pipe.carry,failure);
    struct ret child=call(2,0,0,0,0);
    CHECK(!child.carry,failure);
    if (child.side) {
        CHECK(ok(call(6,pipe.value,0,0,0),0)
              &&ok(call(90,pipe.side,1,0,0),1)
              &&ok(call(6,pipe.side,0,0,0),0),failure);
        if (mode==1||mode==2) {
            CHECK(ok(call(181,mode==1?20:77,0,0,0),0)
                  &&ok(call(23,mode==1?501:777,0,0,0),0),failure);
        } else if (mode==3) {
            CHECK(ok(call(182,20,0,0,0),0)&&ok(call(183,501,0,0,0),0),failure);
        }
        call(59,P(args[0]),P(args),P(env),0);
        done(failure);
    }
    CHECK(ok(call(6,pipe.side,0,0,0),0),failure);
    unsigned char buf[128];
    W used=0;
    for (;;) {
        CHECK(used<sizeof(buf),failure);
        struct ret r=call(3,pipe.value,P(buf+used),sizeof(buf)-used,0);
        CHECK(!r.carry&&r.value<=sizeof(buf)-used,failure);
        if (!r.value) break;
        used+=r.value;
    }
    unsigned word=123;
    CHECK(ok(call(6,pipe.value,0,0,0),0)
          &&ok(call(7,child.value,P(&word),0,0),child.value)&&word==(status<<8)
          &&used==wanted,failure);
    for (W at=0;at<used;++at) CHECK(buf[at]==(unsigned char)expect[at],failure);
}
#define RUN(text,status,mode,...) run((const char *const[]){__VA_ARGS__,0},text,sizeof(text)-1,status,mode)
_Noreturn void probe(void) {
    RUN("uid=0(rootguest) gid=0(wheel) groups=0(wheel)\n",0,0,"/usr/bin/id");
    RUN("uid=501(developer) gid=20(staff) groups=20(staff)\n",0,1,"/usr/bin/id");
    RUN("rootguest\n",0,3,"/usr/bin/id","-run");
    RUN("developer\n",0,3,"/usr/bin/whoami");
    RUN("developer\n",0,1,"/usr/bin/whoami");
    RUN("",1,2,"/usr/bin/whoami");
    RUN("77\n",0,2,"/usr/bin/groups");
    RUN("staff\n",0,1,"/usr/bin/groups");
    RUN("20 0\n",0,3,"/usr/bin/id","-G");
    RUN("777\n",0,2,"/usr/bin/id","-un");
    RUN("from-real-guest=cut\n\n",1,1,"/usr/bin/printenv","FOO","EMPTY","ABSENT");
    RUN("",1,1,"/usr/bin/printenv","ABSENT");
    RUN("FOO=from-real-guest=cut\0EMPTY=\0SECOND=blue\0",0,1,"/usr/bin/printenv","-0");
    SAY("[identity-tools] real uid/gid names, primary groups, printenv bytes and statuses PASS\n");
    done(0);
}

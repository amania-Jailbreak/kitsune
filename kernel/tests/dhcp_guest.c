/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Real DHCP caller; peer independently checks the DORA exchange. */
typedef unsigned long U;
typedef unsigned char B;
#define P(s) ((U)(s))
#define DHCP "kitsune.net.en0.dhcp"
#define INTERFACE "kitsune.net.en0"
#define GATEWAY "kitsune.net.en0.default_gateway"
struct Ret { U n; unsigned c; };
static inline struct Ret s(U nr,U a,U b,U c,U d,U e,U f) {
    register U x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,
        x3 __asm__("x3")=d,x4 __asm__("x4")=e,x5 __asm__("x5")=f,x16 __asm__("x16")=nr;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[k],cs":"+r"(x0),[k]"=&r"(carry):
       "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x16):"cc","memory");
    return (struct Ret){x0,carry};
}
static unsigned len(const char*x){unsigned n=0;while(x[n])n++;return n;}
static void say(const char*x){s(4,1,P(x),len(x),0,0,0);}
__attribute__((noreturn)) static void done(unsigned code){s(1,code,0,0,0,0,0);for(;;){}}
static int ok(struct Ret r,U v){return !r.c&&r.n==v;}
static int err(struct Ret r,U v){return r.c&&r.n==v;}
static void need(int x,unsigned status){if(!x){say("dhcp fixture FAIL\n");done(status);}}
static int eq(const B *a,const B*b,unsigned n){for(unsigned i=0;i<n;i++)if(a[i]!=b[i])return 0;return 1;}
static struct Ret ctl(const char*k,void *old,U *lenp,const void *new,U n){
    return s(274,P(k),len(k),P(old),P(lenp),P(new),n);
}
static int read(const char*k,B *out,U n){U size=n;return ok(ctl(k,out,&size,0,0),0)&&size==n;}
static B SERVER[4]={192,0,2,1}, OLD[4]={192,0,2,2}, LEASED[4]={192,0,2,20},
         PREV_GW[4]={192,0,2,254}, EMPTY[4]={0,0,0,0};
static void state(const B*ip,const B*gw,int enabled,unsigned status){
    B i[20],route[4];need(read(INTERFACE,i,20)&&read(GATEWAY,route,4)&&
        i[1]==(B)enabled&&i[3]==(enabled?24:0)&&eq(i+4,ip,4)&&eq(route,gw,4),status);
}
static void lease(int active,unsigned status){
    B i[16];need(read(DHCP,i,16)&&i[0]==(B)active,status);
    if(active)need(eq(i+4,SERVER,4)&&i[8]>=1&&i[8]<=2&&!i[9]&&!i[10]&&!i[11]
        &&eq(i+12,LEASED,4),status);
    else need(eq(i+4,EMPTY,4)&&eq(i+8,EMPTY,4)&&eq(i+12,EMPTY,4),status);
}
static void send_leased_packet(void){
    static const char msg[]="assigned-address";
    B dst[16]={16,2,195,82,198,51,100,42}; // port 50002, off-link
    B source[16]={16,2,192,0,192,0,2,20}; // bind port 49152
    struct Ret fd=s(97,2,2,17,0,0,0);need(!fd.c,62);
    need(ok(s(104,fd.n,P(source),16,0,0,0),0),63);
    need(ok(s(133,fd.n,P(msg),sizeof(msg)-1,0,P(dst),16),sizeof(msg)-1),64);
    need(ok(s(6,fd.n,0,0,0,0,0),0),65);
}
static int wait_ms(U ms) {
    unsigned tb[2]={0,0};
    if(s((U)-89,P(tb),0,0,0,0,0).n!=0||!tb[0]||!tb[1])return 0;
    U now=s((U)-3,0,0,0,0,0,0).n;
    U delta=(ms*1000000*tb[1]+tb[0]-1)/tb[0];
    return s((U)-90,now+delta,0,0,0,0,0).n==0&&s((U)-3,0,0,0,0,0,0).n>=now+delta;
}
__attribute__((noreturn)) void probe(void){
    B cfg[8]={1,1,24,0,192,0,2,2};
    need(ok(s(20,0,0,0,0,0,0),1),40);
    need(ok(ctl(INTERFACE,0,0,cfg,8),0)&&ok(ctl(GATEWAY,0,0,PREV_GW,4),0),41);
    state(OLD,PREV_GW,1,42);lease(0,43);
    need(err(ctl(DHCP,0,0,SERVER,3),22)&&err(ctl(DHCP,0,0,(void *)1,4),14)&&
        err(ctl(DHCP,0,0,EMPTY,4),22),44);
    struct Ret r=ctl(DHCP,0,0,SERVER,4);
    if(err(r,19)) {
        state(OLD,PREV_GW,1,45);lease(0,46);
        say("dhcp: no trusted RNG, configuration unchanged PASS\n");done(0);
    }
    if(err(r,60)) {
        state(OLD,PREV_GW,1,47);lease(0,48);
        say("dhcp: invalid ACK/timeout, configuration unchanged PASS\n");done(0);
    }
    if(err(r,49)) {
        state(OLD,PREV_GW,1,49);lease(0,50);
        say("dhcp: matching NAK, configuration unchanged PASS\n");done(0);
    }
    need(ok(r,0),51);state(LEASED,SERVER,1,52);lease(1,53);
    send_leased_packet();
    say("dhcp: validated ACK installed leased address and router PASS\n");
    need(wait_ms(2200),54);
    state(EMPTY,EMPTY,0,55);lease(0,56);
    struct Ret expired=s(97,2,2,17,0,0,0);
    B dst[16]={16,2,195,82,198,51,100,42};
    need(!expired.c&&err(s(133,expired.n,P("late"),4,0,P(dst),16),50)
        &&ok(s(6,expired.n,0,0,0,0,0),0),57);
    say("dhcp: lease expiration removed address and router PASS\n");done(0);
}

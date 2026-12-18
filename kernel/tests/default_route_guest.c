/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Route/ARP/UDP fixture using original guest code and closed Ethernet peer. */
typedef unsigned long U;
typedef unsigned char B;
#define P(x) ((U)(x))
#define NODE "kitsune.net.en0.default_gateway"
#define ADDIF 0x8040691aUL
#define DELIF 0x80206919UL
#define GIFLAGS 0xc0206911UL
#define SIFLAGS 0x80206910UL
struct Ret { U n; unsigned c; };
static inline struct Ret sys(U nr,U a,U b,U c,U d,U e,U f) {
    register U x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,
        x3 __asm__("x3")=d,x4 __asm__("x4")=e,x5 __asm__("x5")=f,x16 __asm__("x16")=nr;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[k],cs":"+r"(x0),[k]"=&r"(carry):
       "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x16):"cc","memory");
    return (struct Ret){x0,carry};
}
static unsigned len(const char *s){unsigned n=0;while(s[n])n++;return n;}
static void say(const char*s){sys(4,1,P(s),len(s),0,0,0);}
__attribute__((noreturn)) static void done(unsigned code){sys(1,code,0,0,0,0,0);for(;;){}}
static int ok(struct Ret r,U v){return !r.c&&r.n==v;}
static int err(struct Ret r,U v){return r.c&&r.n==v;}
static void need(int x,unsigned status){if(!x){say("route fixture FAIL\n");done(status);}}
static int eq(const B *a,const B*b,unsigned n){for(unsigned i=0;i<n;i++)if(a[i]!=b[i])return 0;return 1;}
static struct Ret node(void *old,U *lenp,const void *new,U n) {
    return sys(274,P(NODE),len(NODE),P(old),P(lenp),P(new),n);
}
static struct Ret set(const B ip[4]){return node(0,0,ip,4);}
static int get(const B ip[4]){B d[4];U n=4;return ok(node(d,&n,0,0),0)&&n==4&&eq(d,ip,4);}
static const B GW1[4]={192,0,2,1}, GW2[4]={192,0,2,254}, UNKNOWN[4]={192,0,2,253};
static const B NONE[4]={0,0,0,0}, REMOTE[4]={198,51,100,42}, GUEST[4]={192,0,2,2},
               LOCAL[4]={192,0,2,9}, MASK[4]={255,255,255,0}, BCAST[4]={192,0,2,255};
#ifdef ROUTE_BOOT
static void sockaddr(B *s,const B *ip,unsigned port){
    for(unsigned i=0;i<16;i++)s[i]=0;
    s[0]=16;s[1]=2;s[2]=port>>8;s[3]=port;
    for(unsigned i=0;i<4;i++)s[4+i]=ip[i];
}
static void iface(B *b){for(unsigned i=0;i<32;i++)b[i]=0;b[0]='e';b[1]='n';b[2]='0';}
static struct Ret ioctl(U fd,U req,void *p){return sys(54,fd,req,P(p),0,0,0);}
static struct Ret packet(U fd,const B ip[4],const char *payload){
    B dst[16];sockaddr(dst,ip,50002);
    return sys(133,fd,P(payload),len(payload),0,P(dst),16);
}
static int reply(U fd,const B ip[4],const char *want){
    B bytes[24],peer[16],expected[16];unsigned n=16;sockaddr(expected,ip,50002);
    unsigned m=len(want);
    return ok(sys(29,fd,P(bytes),sizeof(bytes),0,P(peer),P(&n)),m)&&
           eq(bytes,(const B*)want,m)&&n==16&&eq(peer,expected,16);
}
static void updown(U fd,int up){
    B r[32];iface(r);need(ok(ioctl(fd,GIFLAGS,r),0),40);
    r[16]=(r[16]&0xfe)|(up!=0);
    need(ok(ioctl(fd,SIFLAGS,r),0),41);
}
__attribute__((noreturn)) void probe(void){
    struct Ret sock=sys(97,2,2,17,0,0,0);
    need(!sock.c,42);
    U fd=sock.n;
    B a[64]={0},sa[16];iface(a);sockaddr(a+16,GUEST,0);sockaddr(a+48,MASK,0);
    need(ok(ioctl(fd,ADDIF,a),0),43);updown(fd,1);
    sockaddr(sa,NONE,49152);
    need(ok(sys(104,fd,P(sa),16,0,0,0),0),44);
    need(get(NONE)&&err(packet(fd,REMOTE,"no-route"),51),45);
    need(err(set(REMOTE),51)&&err(set(GUEST),51)&&err(set(BCAST),51)&&get(NONE),46);
    need(ok(set(GW1),0)&&get(GW1),47);
    need(err(set(REMOTE),51)&&get(GW1),48);
    need(ok(packet(fd,REMOTE,"via-first"),9)&&reply(fd,REMOTE,"from-first"),49);
    need(ok(packet(fd,LOCAL,"direct"),6)&&reply(fd,LOCAL,"from-local"),50);
    need(err(packet(fd,BCAST,"no-broadcast"),51),51);
    need(ok(set(GW2),0)&&get(GW2),52);
    need(ok(packet(fd,REMOTE,"via-second"),10)&&reply(fd,REMOTE,"from-second"),53);
    need(ok(set(UNKNOWN),0)&&err(packet(fd,REMOTE,"no-neighbor"),65),54);
    need(ok(set(NONE),0)&&get(NONE)&&err(packet(fd,REMOTE,"no-route"),51),55);
    need(ok(set(GW1),0),56);
    updown(fd,0);need(get(NONE)&&err(packet(fd,REMOTE,"no-link"),50),57);
    updown(fd,1);need(get(NONE)&&err(packet(fd,REMOTE,"no-route"),51),58);
    need(ok(set(GW1),0),59);
    need(ok(ioctl(fd,DELIF,a),0)&&get(NONE)&&err(set(GW1),50),60);
    need(ok(ioctl(fd,ADDIF,a),0),61);updown(fd,1);
    need(ok(set(GW2),0),62);
    need(ok(sys(183,501,0,0,0,0,0),0),67);
    need(ok(sys(24,0,0,0,0,0,0),0)&&ok(sys(25,0,0,0,0,0,0),501),68);
    need(get(GW2)&&err(set(GW1),1)&&get(GW2),69);
    need(ok(sys(183,0,0,0,0,0,0),0)&&get(GW2),70);
    say("route: PID1 real UID0 loses mutation authority when effective UID drops PASS\n");
    const char *path="/usr/libexec/route-guest",*const av[]={path,0},*const env[]={0};
    unsigned pid=0,status=0;
    need(ok(sys(244,P(&pid),P(path),0,P(av),P(env),0),0)&&pid>1,63);
    need(ok(sys(400,pid,P(&status),0,0,0,0),pid)&&status==0&&get(GW2),64);
    need(ok(sys(6,fd,0,0,0,0,0),0),65);
    say("route: no route, two next hops, connected precedence, unanswered ARP and route removal PASS\n");
    done(0);
}
#else
__attribute__((noreturn)) void probe(void){
    need(get(GW2)&&err(set(GW1),1)&&get(GW2),66);
    say("route: ordinary child read policy and denied mutation PASS\n");done(0);
}
#endif

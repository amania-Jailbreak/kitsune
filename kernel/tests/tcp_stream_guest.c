/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long U;
typedef unsigned char B;
#define P(p) ((U)(p))
#define NODE "kitsune.net.en0"
struct Ret { U n; unsigned c; };
static inline struct Ret s(U nr,U a,U b,U c,U d,U e,U f){
    register U x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,
        x3 __asm__("x3")=d,x4 __asm__("x4")=e,x5 __asm__("x5")=f,x16 __asm__("x16")=nr;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[k],cs":"+r"(x0),[k]"=&r"(carry):
        "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x16):"cc","memory");
    return (struct Ret){x0,carry};
}
static unsigned len(const char*p){unsigned n=0;while(p[n])n++;return n;}
static void say(const char*p){s(4,1,P(p),len(p),0,0,0);}
__attribute__((noreturn)) static void done(unsigned n){s(1,n,0,0,0,0,0);for(;;){}}
static int ok(struct Ret r,U n){return !r.c&&r.n==n;}
static int err(struct Ret r,U n){return r.c&&r.n==n;}
static void need(int x,unsigned v){if(!x){say("tcp fixture FAIL\n");done(v);}}
struct Pollfd { int fd; short events,revents; };
static int readiness(U fd,short events,short wanted){
    struct Pollfd p={(int)fd,events,-1};
    return ok(s(230,P(&p),1,0,0,0,0),wanted?1:0)&&p.revents==wanted;
}
static int equal(const B *x,const char *p,unsigned n){for(unsigned i=0;i<n;i++)if(x[i]!=(B)p[i])return 0;return 1;}
#ifdef TCP_NONBLOCK
static short await_events(U fd,short mask){
    struct Pollfd p={(int)fd,mask,0};
    for(unsigned i=0;i<100000;i++){
        struct Ret r=s(230,P(&p),1,0,0,0,0);
        if(r.c)return -1;
        if(r.n==1)return p.revents;
        for(unsigned j=0;j<1500;j++) __asm__ volatile("yield");
    }
    return -2;
}
static int so_error(U fd){
    int value=-1;unsigned len=4;
    return ok(s(118,fd,0xffff,0x1007,P(&value),P(&len),0),0)&&len==4?value:-1;
}
#endif
#ifdef TCP_BOOT
__attribute__((noreturn)) void probe(void) {
    B cfg[8]={1,1,24,0,192,0,2,2};
    need(ok(s(274,P(NODE),len(NODE),0,0,P(cfg),8),0),41);
    const char *path="/usr/libexec/tcp-stream-guest",*const av[]={path,0},*const env[]={0};
    unsigned pid=0,code=0;
    need(ok(s(244,P(&pid),P(path),0,P(av),P(env),0),0)&&pid>1,42);
    need(ok(s(400,pid,P(&code),0,0,0,0),pid)&&code==0,43);
    say("tcp: parent observed real child exit PASS\n");
    done(0);
}
#else
__attribute__((noreturn)) void probe(void) {
    B target[16]={16,2,195,83,192,0,2,1}, data[64]={0};
    const char msg[]="client-stream", expected[]="server-stream!";
    struct Ret fd=s(97,2,1,6,0,0,0);
    need(!fd.c&&err(s(97,2,1,6,0,0,0),55),50);
    need(err(s(3,fd.n,P(data),1,0,0,0),57),51);
    need(readiness(fd.n,5,0),65);
#ifdef TCP_NONBLOCK
    struct Ret fl=s(92,fd.n,3,0,0,0,0);
    need(!fl.c&&ok(s(92,fd.n,4,fl.n|4,0,0,0),0)&&ok(s(92,fd.n,3,0,0,0,0),fl.n|4),72);
#endif
    struct Ret open=s(98,fd.n,P(target),sizeof(target),0,0,0);
#ifdef TCP_NONBLOCK
    if(err(open,36)){
        need(err(s(98,fd.n,P(target),sizeof(target),0,0,0),37),73);
        need(err(s(3,fd.n,P(data),1,0,0,0),35),74);
        short events=await_events(fd.n,4);
        need(events==4||events==8,75);
        unsigned no_consume=4;
        need(err(s(118,fd.n,0xffff,0x1007,1,P(&no_consume),0),14),80);
        int result=so_error(fd.n);
        need(result>=0&&so_error(fd.n)==0,76);
        need((events==4)==(result==0),77);
        open=(struct Ret){.c=result!=0,.n=(U)result};
        if(!result) need(err(s(3,fd.n,P(data),1,0,0,0),35),78);
        say("tcp-nonblock: EINPROGRESS, EALREADY, EAGAIN and SO_ERROR PASS\n");
    }
#endif
    if(err(open,19)||err(open,61)||err(open,60)){
        if(open.n!=19)need(readiness(fd.n,0,8),66);
        need(err(s(4,fd.n,P(msg),sizeof(msg)-1,0,0,0),57)&&ok(s(6,fd.n,0,0,0,0,0),0),52);
        if(open.n==19)say("tcp: no trusted entropy, no wire fallback PASS\n");
        if(open.n==61)say("tcp: matching SYN reset refused connect PASS\n");
        if(open.n==60)say("tcp: handshake timeout did not connect PASS\n");
        done(0);
    }
    need(ok(open,0)&&err(s(98,fd.n,P(target),sizeof(target),0,0,0),56),53);
    need(readiness(fd.n,5,4),67);
    need(err(s(4,fd.n,1,4,0,0,0),14),54);
    need(ok(s(4,fd.n,P(msg),sizeof(msg)-1,0,0,0),sizeof(msg)-1),55);
#ifdef TCP_NONBLOCK
    need(err(s(4,fd.n,P(msg),1,0,0,0),35),81);
#endif
    need(err(s(3,fd.n,1,4,0,0,0),14),56);
#ifdef TCP_NONBLOCK
    need(await_events(fd.n,1)==1,79);
#endif
    need(ok(s(3,fd.n,P(data),5,0,0,0),5)&&equal(data,expected,5),57);
    need(readiness(fd.n,5,1),68);
    need(ok(s(3,fd.n,P(data),sizeof(data),0,0,0),sizeof(expected)-1-5)&&
         equal(data,expected+5,sizeof(expected)-1-5),58);
    need(readiness(fd.n,5,0),69);
    struct Ret dup=s(41,fd.n,0,0,0,0,0);
    need(!dup.c&&ok(s(6,fd.n,0,0,0,0,0),0),59);
#ifdef TCP_NONBLOCK
    struct Ret inherited=s(92,dup.n,3,0,0,0,0);
    need(!inherited.c&&(inherited.n&4),82);
#endif
    struct Ret shut=s(134,dup.n,1,0,0,0,0);
    if(err(shut,54)){
        need(err(s(3,dup.n,P(data),sizeof(data),0,0,0),54),60);
        need(readiness(dup.n,0,8),70);
        say("tcp: in-sequence reset ended the stream; stale reset was ignored PASS\n");
    } else {
        need(ok(shut,0)&&ok(s(3,dup.n,P(data),sizeof(data),0,0,0),0)&&
             err(s(4,dup.n,P(msg),1,0,0,0),32),61);
        need(readiness(dup.n,5,0x11),71);
        say("tcp: handshake, ordered stream, independent reads, FIN and EOF PASS\n");
    }
    need(ok(s(6,dup.n,0,0,0,0,0),0),62);
    struct Ret next=s(97,2,1,6,0,0,0);
    need(!next.c&&ok(s(6,next.n,0,0,0,0,0),0),63);
    say("tcp-poll: genuine readiness transitions PASS\n");
    done(0);
}
#endif

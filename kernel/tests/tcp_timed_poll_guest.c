// SPDX-License-Identifier: MIT OR Apache-2.0
typedef unsigned long U;
typedef unsigned char B;
#define P(p) ((U)(p))
struct Ret { U n; unsigned c; };
static inline struct Ret s(U nr,U a,U b,U c,U d,U e){
 register U x0 __asm("x0")=a,x1 __asm("x1")=b,x2 __asm("x2")=c,
 x3 __asm("x3")=d,x4 __asm("x4")=e,x16 __asm("x16")=nr;
 unsigned carry;
 __asm volatile("svc #0x80\n\tcset %w[k],cs":"+r"(x0),"+r"(x1),[k]"=&r"(carry):
 "r"(x2),"r"(x3),"r"(x4),"r"(x16):"cc","memory");
 return (struct Ret){x0,carry};
}
static unsigned len(const char*p){unsigned n=0;while(p[n])n++;return n;}
static void say(const char*p){s(4,1,P(p),len(p),0,0);}
__attribute__((noreturn)) static void done(unsigned n){s(1,n,0,0,0,0);for(;;){}}
static int ok(struct Ret r,U n){return !r.c&&r.n==n;}
static int err(struct Ret r,U n){return r.c&&r.n==n;}
static void need(int x,unsigned v){if(!x){say("tcp timed fixture FAIL\n");done(v);}}
static int equal(const B*x,const char*p,unsigned n){for(unsigned i=0;i<n;i++)if(x[i]!=(B)p[i])return 0;return 1;}
static U counter(void){U x;__asm volatile("isb\n\tmrs %0,cntpct_el0":"=r"(x));return x;}
static U freq(void){U x;__asm volatile("mrs %0,cntfrq_el0":"=r"(x));return x;}
struct Pollfd {int fd; short events,revents;};
static struct Ret pipe_open(int *write_end){
 register U x0 __asm("x0")=0,x1 __asm("x1")=0,x16 __asm("x16")=42;
 unsigned carry;
 __asm volatile("svc #0x80\n\tcset %w[k],cs":"+r"(x0),"+r"(x1),[k]"=&r"(carry):"r"(x16):"cc","memory");
 *write_end=(int)x1;return (struct Ret){x0,carry};
}
static int fork_probe(void){
 register U x0 __asm("x0")=0,x1 __asm("x1")=0,x16 __asm("x16")=2;
 unsigned carry;
 __asm volatile("svc #0x80\n\tcset %w[k],cs":"+r"(x0),"+r"(x1),[k]"=&r"(carry):"r"(x16):"cc","memory");
 return carry?-1:(x1?0:(int)x0);
}
static volatile unsigned alarms;
static void handler(U sig){if(sig!=14)done(89);alarms++;}
__attribute__((noreturn)) static void tramp(void(*h)(U),U style,U sig,void *info,void *ctx,U tok){
 if(style!=1||!info||!ctx||h!=handler)done(90);
 h(sig);s(184,P(ctx),style,tok,0,0);done(91);
}
void probe(void){
 B target[16]={16,2,195,83,192,0,2,1},data[64]={0};
 const char msg[]="client-stream", expected[]="server-stream!";
 U hz=freq();
 int pipe_writer=0;
 struct Ret pr=pipe_open(&pipe_writer), fd=s(97,2,1,6,0,0);
 need(hz&&!pr.c&&!fd.c,50);
 struct Pollfd p[]={{(int)pr.n,1,123},{(int)fd.n,4,123}};
 struct Ret flags=s(92,fd.n,3,0,0,0);
 need(!flags.c&&ok(s(92,fd.n,4,flags.n|4,0,0),0),51);
 need(err(s(98,fd.n,P(target),16,0,0),36),52);
 U t=counter();
 need(ok(s(230,P(p),2,1000,0,0),1)&&p[0].revents==0&&p[1].revents==4,53);
 need(counter()-t<hz,54);
 int socket_error=-1;unsigned size=4;
 need(ok(s(118,fd.n,0xffff,0x1007,P(&socket_error),P(&size)),0)&&!socket_error&&size==4,55);
 p[1].events=1;
 t=counter();
 need(ok(s(230,P(p),2,31,0,0),0)&&p[0].revents==0&&p[1].revents==0,56);
 U elapsed=(counter()-t)*1000/hz;
 need(err(s(230,P(p),2,1001,0,0),45)&&err(s(230,P(p),1,40,0,0),45),71);
 int pid=fork_probe();
 if(pid==0)done(17);
 need(pid>0&&err(s(230,P(p),2,40,0,0),45),72);
 unsigned child_status=0;
 need(ok(s(400,pid,P(&child_status),0,0,0),pid)&&child_status==17*256,73);
 need(elapsed>=30&&elapsed<150,57);
 struct { U handler,tramp; unsigned mask,flags;} sa={P(handler),P(tramp),0,0};
 struct { long interval_sec; int interval_usec,pad0; long sec; int usec,pad1;} alarm={0,0,0,0,25000,0};
 need(ok(s(46,14,P(&sa),0,0,0),0),58);
 need(ok(s(83,0,P(&alarm),0,0,0),0),59);
 p[0].revents=123;p[1].revents=123;
 t=counter();
 need(err(s(230,P(p),2,1000,0,0),4)&&alarms==1&&p[0].revents==123&&p[1].revents==123,60);
 elapsed=(counter()-t)*1000/hz;
 need(elapsed>=24&&elapsed<200,61);
 need(ok(s(4,pipe_writer,P("x"),1,0,0),1),62);
 need(ok(s(230,P(p),2,1000,0,0),1)&&p[0].revents==1&&!p[1].revents,63);
 need(ok(s(3,pr.n,P(data),1,0,0),1)&&data[0]=='x',64);
 need(ok(s(4,fd.n,P(msg),sizeof(msg)-1,0,0),sizeof(msg)-1),65);
 need(ok(s(230,P(p),2,1000,0,0),1)&&!p[0].revents&&p[1].revents==1,66);
 need(ok(s(3,fd.n,P(data),5,0,0),5)&&equal(data,expected,5),67);
 need(ok(s(3,fd.n,P(data),sizeof(data),0,0),sizeof(expected)-1-5)&&equal(data,expected+5,sizeof(expected)-1-5),68);
 need(ok(s(134,fd.n,1,0,0,0),0)&&ok(s(3,fd.n,P(data),sizeof(data),0,0),0),69);
 need(ok(s(6,fd.n,0,0,0,0),0)&&ok(s(6,pr.n,0,0,0,0),0)&&ok(s(6,pipe_writer,0,0,0,0),0),70);
 say("tcp-timed: actual connect and data, co-poll pipe, elapsed timeout and alarm EINTR PASS (scope refusal verified)\n");
 done(0);
}

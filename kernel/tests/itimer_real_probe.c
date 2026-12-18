/* Original freestanding Darwin signal/timer acceptance guest.
 * Licence: MIT OR Apache-2.0.
 * Build with clang --target=arm64-apple-macos11 -ffreestanding,
 * then link with -e _probe via the external static payload test pipeline.
 */
typedef unsigned long U;
typedef unsigned int W;
static volatile W delivered;
struct R{U n; unsigned c;};
static inline struct R sc(U nr,U a,U b,U c){
 register U x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x16 __asm__("x16")=nr; unsigned f;
 __asm__ volatile("svc #0x80\n\tcset %w[f],cs":"+r"(x0),[f]"=&r"(f):"r"(x1),"r"(x2),"r"(x16):"cc","memory");return (struct R){x0,f};
}
#define P(x) ((U)(x))
__attribute__((noreturn)) static void done(U n){sc(1,n,0,0);for(;;){}}
static void say(const char*s,U n){sc(4,2,P(s),n);}
typedef struct { long sec; int usec; int pad; } TV;
typedef struct { TV interval; TV value; } IT;
static void handler(U sig){if(sig!=14)done(89);delivered++;}
__attribute__((noreturn)) static void tramp(void(*h)(U),U style,U sig,void *info,void *ctx,U tok) {
 if(style!=1||!info||!ctx||h!=handler)done(90);
 h(sig); sc(184,P(ctx),style,tok);done(91);
}
static U cnt(void){U a;__asm__ volatile("isb\n\tmrs %0, cntpct_el0":"=r"(a));return a;}
static U freq(void){U a;__asm__ volatile("mrs %0, cntfrq_el0":"=r"(a));return a;}
static void wait(U ticks){U start=cnt();while(cnt()-start<ticks){}}
static int err(struct R r,U e){return r.c&&r.n==e;}
static int set(IT*a,IT*b){return sc(83,0,P(a),P(b)).c;}
void probe(void){
 struct {U handler,tramp; W mask,flags;} a={P(handler),P(tramp),0,0};
 IT old={{0}}, off={{0}}, slow={{0},{0,400000}}, fast={{0},{0,25000}}, repeat={{0,25000},{0,25000}}, bad={{0},{0,1000000}};
 U hz=freq(); char b;
 if(!hz||sc(46,14,P(&a),0).c)done(81);
 if(set(&slow,&old)||old.value.sec||old.value.usec)done(82);
 if(sc(86,0,P(&old),0).c||old.value.sec||old.value.usec<=0||old.value.usec>400000)done(83);
 if(!err(sc(83,0,P(&bad),0),22)||!err(sc(83,0,P(&off),1),14)||!err(sc(86,1,P(&old),0),45))done(84);
 if(set(&off,&old)||old.value.usec<=0||old.value.usec>400000)done(85);
 wait(hz/2); if(delivered)done(86);
 if(set(&slow,0)||set(&fast,&old)||old.value.usec<=0||old.value.usec>400000)done(87);
 wait(hz/8); if(delivered!=1)done(88);
 if(set(&repeat,0))done(92);
 wait(hz/7); if(delivered<3||set(&off,&old)||old.interval.usec!=25000)done(93);
 W before=delivered;
 static const char stage[]="[itimer] entering tty read without input\n";say(stage,sizeof(stage)-1);
 if(set(&slow,0)||!err(sc(3,0,P(&b),1),4)||delivered!=before+1)done(94);
 static const char pass[]="[itimer] cancel, replace, periodic CPU IRQ and tty EINTR PASS\n";say(pass,sizeof(pass)-1);done(0);
}

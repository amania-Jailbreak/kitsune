/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Independent guest checks of the scoped two-child scheduler. */
typedef unsigned long u64; typedef unsigned int u32;
#define P(x) ((u64)(x))
#define EXE "/usr/libexec/kitsune-multi-child"
#define SEED 0x1023456789abcdefUL
#define PARENT 0x13579bdf2468ace0UL
#define GUARD1 0x77889900u
#define GUARD2 0x55117722u
#define SENTINEL 0xdeadbeefu
extern volatile u64 marker;
struct R {u64 n; unsigned c;};
static inline struct R svc(u64 nr,u64 a,u64 b,u64 c,u64 d,u64 e){
 register u64 x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=d,x4 __asm__("x4")=e,x16 __asm__("x16")=nr;
 unsigned carry;
 __asm__ volatile("svc #0x80\n\tcset %w[c],cs" : "+r"(x0),[c]"=&r"(carry) : "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x16) : "cc","memory");
 return (struct R){x0,carry};
}
static int ok(struct R r,u64 n){return !r.c&&r.n==n;}
static int err(struct R r,u64 n){return r.c&&r.n==n;}
static int eq(const char*a,const char*b){if(!a||!b)return 0;while(*a&&*a==*b){a++;b++;}return *a==*b;}
static void add(char*out,unsigned*n,const char*s){while(*s)out[(*n)++]=*s++;}
static void hx(char*out,unsigned*n,u64 v){add(out,n,"0x");for(int b=60;b>=0;b-=4)out[(*n)++]="0123456789abcdef"[(v>>b)&15];}
static void say(const char*tag,const char*level,u64 a,u64 b,u64 c){
 char out[208];unsigned n=0;add(out,&n,"[multi-probe] ");add(out,&n,tag);add(out,&n,": ");add(out,&n,level);add(out,&n," a=");hx(out,&n,a);add(out,&n," b=");hx(out,&n,b);add(out,&n," c=");hx(out,&n,c);out[n++]='\n';svc(4,2,P(out),n,0,0);
}
static unsigned row(const char*name,int yes,u64 a,u64 b,u64 c){say(name,yes?"PASS":"FAIL",a,b,c);return !yes;}
static u64 absclock(void){return svc((u64)-3,0,0,0,0,0).n;}
static u64 limit(u64 ms){
 struct{u32 numer,denom;} tb={0,0};
 if(svc((u64)-89,P(&tb),0,0,0,0).n!=0||!tb.numer||!tb.denom)return 0;
 u64 ns=ms*1000000;
 return absclock()+(ns*tb.denom+tb.numer-1)/tb.numer;
}
static int until(u64 d){return d&&svc((u64)-90,d,0,0,0,0).n==0&&absclock()>=d;}
static struct R pid(void){return svc(20,0,0,0,0,0);}
static struct R ppid(void){return svc(39,0,0,0,0,0);}
static struct R wait(u64 pid_,u32*status,u64 flags){return svc(7,pid_,P(status),flags,0,0);}
static struct R spawn(u32*p,const char *id,const char *env){
 const char*const av[]={EXE,id,0}; const char*const ep[]={env,0};
 return svc(244,P(p),P(EXE),0,P(av),P(ep));
}
__attribute__((noreturn)) static void done(unsigned code){svc(1,code,0,0,0,0);for(;;){}}
#ifdef CHILD
__attribute__((noreturn)) void probe(u64 argc,const char**argv,const char**env){
 if(argc!=2||!argv||!eq(argv[0],EXE)||!argv[1]||argv[2]||!env||!env[0]||env[1]){say("CHILD-args","FAIL",argc,0,0);done(81);}
 const char *id=argv[1],*ename=env[0],*label;
 unsigned code;
 u64 want;
 if(eq(id,"A")&&eq(ename,"KITSUNE_MULTI=A")){label="A-entry";want=0xa111111111111111UL;code=17;}
 else if(eq(id,"B")&&eq(ename,"KITSUNE_MULTI=B")){label="B-entry";want=0xb222222222222222UL;code=42;}
 else if(eq(id,"B2")&&eq(ename,"KITSUNE_MULTI=B2")){label="B2-entry";want=0xb333333333333333UL;code=0;}
 else if(eq(id,"C")&&eq(ename,"KITSUNE_MULTI=C")){label="C-entry";want=0xc444444444444444UL;code=29;}
 else {say("CHILD-env","FAIL",0,0,0);done(82);}
 struct R me=pid(),pa=ppid();
 unsigned bad=row(label,!me.c&&me.n>1&&ok(pa,1)&&marker==SEED,me.n,P(&marker),marker);
 marker=want;
 if(eq(id,"A")){
  u64 d=limit(285),before=absclock();
  say("A-sleep-enter","OBS",me.n,before,d);
  int slept=until(d);u64 now=absclock();
  bad+=row("A-woke-after-deadline",slept&&marker==want&&ok(pid(),me.n)&&ok(ppid(),1),me.n,now,d);
 }
 bad+=row(eq(id,"A")?"A-exit":eq(id,"B")?"B-exit":eq(id,"B2")?"B2-exit":"C-exit",marker==want,me.n,absclock(),code);
 done(bad?83:code);
}
#else
struct S {u32 leading,status,trailing;};
static struct S slot(void){return (struct S){GUARD1,SENTINEL,GUARD2};}
static int cell(const struct S *s,u32 v){return s->leading==GUARD1&&s->status==v&&s->trailing==GUARD2;}
__attribute__((noreturn)) void probe(void){
 unsigned bad=0;
 u32 a=SENTINEL,b=SENTINEL,b2=SENTINEL,c=SENTINEL;
 marker=PARENT;
 struct R s1=spawn(&a,"A","KITSUNE_MULTI=A"),s2=spawn(&b,"B","KITSUNE_MULTI=B");
 bad+=row("MS-1-two-live",ok(pid(),1)&&ok(s1,0)&&ok(s2,0)&&a>1&&b>1&&a!=b&&a!=SENTINEL&&b!=SENTINEL,a,b,P(&marker));
 if(bad)done(85);
#ifdef CAPACITY_CONTROL
 u32 third=SENTINEL;
 struct R full=spawn(&third,"C","KITSUNE_MULTI=C");
 bad+=row("MS-1-capacity-rejects-third",err(full,35)&&third==SENTINEL,full.n,third,0);
#endif
 struct S ws=slot();
 struct R w1=wait(a,&ws.status,1),w2=wait(b,&ws.status,1), wx=wait(0x7fffffffu,&ws.status,1);
 bad+=row("MS-2-WNOHANG-both",ok(w1,0)&&ok(w2,0)&&err(wx,10)&&cell(&ws,SENTINEL),w1.n,w2.n,ws.status);
 say("MS-3-block-select-B","OBS",b,absclock(),0);
 struct R wb=wait(b,&ws.status,0);
 bad+=row("MS-3-reap-B",ok(wb,b)&&cell(&ws,0x2a00)&&marker==PARENT,wb.n,ws.status,absclock());
 ws=slot(); w1=wait(a,&ws.status,1);
 bad+=row("MS-4-A-still-live",ok(w1,0)&&cell(&ws,SENTINEL),a,w1.n,absclock());
 struct R sp=spawn(&b2,"B2","KITSUNE_MULTI=B2");
 if(!ok(sp,0)||b2<=1||b2==a||b2==b||b2==SENTINEL){say("MS-4-restart","FAIL",sp.n,b2,a);done(86);}
 struct R wr=wait(b2,&ws.status,0);
 bad+=row("MS-4-replacement-reaped",ok(wr,b2)&&cell(&ws,0)&&marker==PARENT,wr.n,ws.status,absclock());
 ws=slot(); struct R wa=wait((u64)-1,&ws.status,0);
 struct R empty=wait((u64)-1,&ws.status,1);
 bad+=row("MS-5-wait-any-A",ok(wa,a)&&cell(&ws,0x1100)&&err(empty,10)&&marker==PARENT,wa.n,ws.status,absclock());
 sp=spawn(&c,"C","KITSUNE_MULTI=C");
 if(!ok(sp,0)||c<=1||c==a||c==b||c==b2||c==SENTINEL){say("MS-6-parent-Mach-wait","FAIL",sp.n,c,0);done(87);}
 ws=slot();u64 d=limit(125);say("MS-6-parent-Mach-enter","OBS",c,absclock(),d);
 int slept=until(d);u64 end=absclock();
 struct R wc=wait(c,&ws.status,1);
 bad+=row("MS-6-parent-Mach-wait",slept&&ok(wc,c)&&cell(&ws,0x1d00)&&marker==PARENT,wc.n,ws.status,end);
 done(bad?95:0);
}
#endif

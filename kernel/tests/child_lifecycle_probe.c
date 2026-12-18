/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Independent guest validation of specs/56_darwin_child_lifecycle.jsonl. */
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned char u8;
#define P(p) ((u64)(p))
#define ORIGINAL 0x1023456789abcdefUL
#define PARENT   0xcafe123456778899UL
#define CHILD    0xbeef987654332211UL
#define KPATH "/usr/libexec/kitsune-child"
#define KARG "argv-one"
#define KENV "KITSUNE_CHILD_PROBE=env-one"
extern volatile u64 shared_va_marker;
struct answer {u64 n; unsigned c;};
static inline struct answer svc(u64 nr,u64 a,u64 b,u64 c,u64 d,u64 e){
 register u64 x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=d,x4 __asm__("x4")=e,x16 __asm__("x16")=nr;
 unsigned carry;
 __asm__ volatile("svc #0x80\n\tcset %w[c],cs" : "+r"(x0),[c]"=&r"(carry) : "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x16) : "cc","memory");
 return (struct answer){x0,carry};
}
static void append(char *out,unsigned *i,const char *s){while(*s)out[(*i)++]=*s++;}
static void hex(char*out,unsigned*i,u64 v){append(out,i,"0x");for(int s=60;s>=0;s-=4)out[(*i)++]="0123456789abcdef"[(v>>s)&15];}
static void logger(const char *tag,const char *verdict,u64 a,u64 b,u64 c){
 char out[192];unsigned i=0;append(out,&i,"[proc-probe] ");append(out,&i,tag);append(out,&i,": ");append(out,&i,verdict); append(out,&i," a=");hex(out,&i,a);append(out,&i," b=");hex(out,&i,b);append(out,&i," c=");hex(out,&i,c);out[i++]='\n';svc(4,2,P(out),i,0,0);
}
static int eq(const char*a,const char*b){if(!a||!b)return 0;while(*a&&*a==*b){a++;b++;}return *a==*b;}
static int ok(struct answer r,u64 v){return !r.c&&r.n==v;}
static int err(struct answer r,u64 e){return r.c&&r.n==e;}
__attribute__((noreturn)) static void done(unsigned code){svc(1,code,0,0,0,0);for(;;){}}
static struct answer wait(u64 nr,u64 pid,void *st,u64 flags){return svc(nr,pid,P(st),flags,0,0);}
static struct answer spawn(u32 *pid,const char*path,const char*const*argv,const char*const*env){return svc(244,P(pid),P(path),0,P(argv),P(env));}
static u64 abstime(void){return svc((u64)-3,0,0,0,0,0).n;}
static int delay(unsigned ms){
 struct {u32 numer,denom;} v={0,0};
 if(!ok(svc((u64)-89,P(&v),0,0,0,0),0)||!v.numer||!v.denom)return 0;
 u64 now=abstime(), ticks=((u64)ms*1000000*v.denom+v.numer-1)/v.numer;
 return ok(svc((u64)-90,now+ticks,0,0,0,0),0)&&abstime()>=now+ticks;
}
#ifdef CHILD_MODE
__attribute__((noreturn)) void probe(u64 argc,const char**argv,const char**env){
 struct answer me=svc(20,0,0,0,0,0), parent=svc(39,0,0,0,0,0);
 int identity=!me.c&&me.n>1&&ok(parent,1)&&argc==2&&argv&&eq(argv[0],KPATH)&&eq(argv[1],KARG)&&!argv[2]&&env&&eq(env[0],KENV)&&!env[1];
 logger("PROC-child-identity-argv-env",identity?"PASS":"FAIL",me.n,parent.n,argc);
 int separate=shared_va_marker==ORIGINAL;
 shared_va_marker=CHILD;
 separate=separate&&shared_va_marker==CHILD;
 logger("PROC-child-address-marker",separate?"PASS":"FAIL",P(&shared_va_marker),shared_va_marker,ORIGINAL);
 if(!identity||!separate)done(88);
#ifdef CHILD_DELAY_MS
 if(!delay(CHILD_DELAY_MS)){logger("PROC-child-timer","FAIL",me.n,0,0);done(89);}
#endif
 logger("PROC-child-exiting-42","PASS",me.n,parent.n,42);
 done(42);
}
#else
#define GUARD_A 0x13572468u
#define GUARD_B 0x24681357u
#define ST_INIT 0xc0ffee11u
struct status {u32 before, st, after;};
static struct status create_status(void){return (struct status){GUARD_A,ST_INIT,GUARD_B};}
static int guard(const struct status*s,u32 v){return s->before==GUARD_A&&s->after==GUARD_B&&s->st==v;}
static unsigned row(const char*name,int pass,u64 a,u64 b,u64 c){logger(name,pass?"PASS":"FAIL",a,b,c);return !pass;}
__attribute__((noreturn)) void probe(void){
 unsigned bad=0; const char*const av[]={KPATH,KARG,0};const char*const ep[]={KENV,0};
 struct answer self=svc(20,0,0,0,0,0);
 struct status st=create_status();
 u32 pid=0xdeadbeef;
 struct answer none=wait(7,(u64)-1,&st.st,1);
 struct answer missing=spawn(&pid,"/usr/libexec/does-not-exist-probe",av,ep);
 struct answer again=wait(7,(u64)-1,&st.st,1);
 bad+=row("PROC-5",ok(self,1)&&err(none,10)&&err(missing,2)&&pid==0xdeadbeef&&err(again,10)&&guard(&st,ST_INIT),missing.n,pid,again.n);
 shared_va_marker=PARENT;
 struct answer p=spawn(&pid,KPATH,av,ep);
 bad+=row("PROC-1",ok(p,0)&&pid>1&&pid!=0xdeadbeef,p.n,pid,self.n);
 if(p.c||pid<=1||pid==0xdeadbeef)done(90);
 st=create_status();
 struct answer w=wait(7,pid,&st.st,1), absent=wait(7,0x7fffffffu,&st.st,1);
 bad+=row("PROC-3",ok(w,0)&&err(absent,10)&&guard(&st,ST_INIT),w.n,absent.n,st.st);
#ifdef PARENT_DELAY_MS
 if(!delay(PARENT_DELAY_MS)){logger("PROC-parent-timer","FAIL",pid,0,0);done(93);}
#endif
 logger("PROC-4-invalid-wait-enter","OBS",pid,0,0);
 struct answer fault=wait(7,pid,(void *)0x8,0);
 struct answer good=wait(7,pid,&st.st,0);
 u32 word=st.st;int guarded=guard(&st,0x2a00);
 struct answer duplicate=wait(7,pid,&st.st,1);
 bad+=row("PROC-4",err(fault,14)&&ok(good,pid)&&guarded&&err(duplicate,10)&&guard(&st,0x2a00),fault.n,word,duplicate.n);
 bad+=row("PROC-2",shared_va_marker==PARENT,P(&shared_va_marker),shared_va_marker,PARENT);
 u32 second=0xdeadbeefu; st=create_status();
 p=spawn(&second,KPATH,av,ep);
 if(p.c||second<=1||second==0xdeadbeefu){logger("PROC-6","FAIL",p.n,second,0);done(94);}
 logger("PROC-6-block-enter","OBS",second,abstime(),0);
 struct answer block=wait(400,second,&st.st,0);
 bad+=row("PROC-6",ok(block,second)&&guard(&st,0x2a00)&&shared_va_marker==PARENT,block.n,st.st,abstime());
 done(bad?95:0);
}
#endif

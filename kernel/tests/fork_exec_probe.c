/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Independent guest validation of specs/57_darwin_process_control.jsonl. */
typedef unsigned long u64;
typedef unsigned int u32;
#define P(x) ((u64)(x))
#define EXEC_PATH "/usr/libexec/kitsune-exec-replacement"
#define ARG "exec-arg"
#define ENV "KITSUNE_EXEC=clean"
#define PARENT_MARK 0x1023456789abcdefUL
#define BEFORE_EXEC 0xbeef987654332211UL
#define NEW_MARK    0x123456789abcdef0UL
struct result { u64 v,x1; unsigned c; };
extern volatile u64 same_va;
static inline struct result trap(u64 nr,u64 a,u64 b,u64 c,u64 d) {
 register u64 x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=d,x16 __asm__("x16")=nr;
 unsigned carry;
 __asm__ volatile("svc #0x80\n\tcset %w[c],cs" : "+r"(x0), "+r"(x1), [c]"=&r"(carry) : "r"(x2), "r"(x3), "r"(x16) : "cc","memory");
 return (struct result){x0,x1,carry};
}
static void add(char*out,unsigned*n,const char*s){while(*s)out[(*n)++]=*s++;}
static void hx(char*out,unsigned*n,u64 v){add(out,n,"0x");for(int b=60;b>=0;b-=4)out[(*n)++]="0123456789abcdef"[(v>>b)&15];}
static void say(const char*tag,const char*level,u64 a,u64 b,u64 c){
 char out[200];unsigned n=0;add(out,&n,"[fork-probe] ");add(out,&n,tag);add(out,&n,": ");add(out,&n,level);add(out,&n," a=");hx(out,&n,a);add(out,&n," b=");hx(out,&n,b);add(out,&n," c=");hx(out,&n,c);out[n++]='\n';trap(4,2,P(out),n,0);
}
static unsigned row(const char*label,int yes,u64 a,u64 b,u64 c){say(label,yes?"PASS":"FAIL",a,b,c);return !yes;}
static int ok(struct result r,u64 v){return !r.c&&r.v==v;}
static int err(struct result r,u64 e){return r.c&&r.v==e;}
static int eq(const char*a,const char*b){if(!a||!b)return 0;while(*a&&*a==*b){a++;b++;}return *a==*b;}
static u64 task_self(void){return trap((u64)-28,0,0,0,0).v;}
static u64 decode_right(const char*s){
 u64 v=0;if(!s)return 0;
 for(unsigned i=0;i<16;i++){
  unsigned c=s[i];if(c>='0'&&c<='9')c-='0';else if(c>='a'&&c<='f')c-='a'-10;else return 0;
  v=(v<<4)|c;
 }
 return s[16]?0:v;
}
static struct result pid(void){return trap(20,0,0,0,0);}
static struct result ppid(void){return trap(39,0,0,0,0);}
static struct result exec(const char*p,const char*const*a,const char*const*e){return trap(59,P(p),P(a),P(e),0);}
static struct result kill(u64 pid_,u64 sig){return trap(37,pid_,sig,0,0);}
static struct result wait(u64 pid_,u32*status,u64 flags){return trap(7,pid_,P(status),flags,0);}
__attribute__((noreturn)) static void done(unsigned x){trap(1,x,0,0,0);for(;;){}}
#ifdef REPLACEMENT
__attribute__((noreturn)) void probe(u64 argc,const char**argv,const char**env){
 struct result me=pid(),parent=ppid();
 unsigned bad=row("FE-4-replacement-entry",!me.c&&me.v>1&&ok(parent,1)&&same_va==NEW_MARK&&argc==3&&argv&&eq(argv[0],EXEC_PATH)&&eq(argv[1],ARG)&&!argv[3]&&env&&eq(env[0],ENV)&&!env[1],me.v,parent.v,same_va);
 say("FE-4-replacement-marker-va",bad?"FAIL":"PASS",P(&same_va),same_va,argc);
 bad+=row("SELF-exec-retains",decode_right(argv[2])!=0&&task_self()==decode_right(argv[2]),task_self(),decode_right(argv[2]),0);
 done(bad?84:42);
}
#else
__attribute__((noreturn)) void probe(void){
 unsigned bad=0; char right[17]={0}; const char*const av[]={EXEC_PATH,ARG,right,0}; const char*const ep[]={ENV,0};
 struct result me=pid(); same_va=PARENT_MARK;
 struct result f=trap(2,0,0,0,0);
 if(!f.c&&f.x1==1) {
  struct result c=pid(),parent=ppid();
  unsigned cbad=row("FE-1-fork-child",f.v>1&&ok(c,f.v)&&ok(parent,1)&&same_va==PARENT_MARK,f.v,c.v,same_va);
  same_va=BEFORE_EXEC;
  u64 own=task_self();
  for(unsigned i=0;i<16;i++)right[i]="0123456789abcdef"[(own>>(60-i*4))&15];
  cbad+=row("SELF-local-and-deny-host",own!=0&&task_self()==own&&trap((u64)-29,0,0,0,0).v==5,own,task_self(),0);
  struct result absent=exec("/usr/libexec/kitsune-missing-exec",av,ep);
  cbad+=row("FE-3-old-image-survives-ENOENT",err(absent,2)&&same_va==BEFORE_EXEC&&ok(pid(),f.v)&&ok(ppid(),1),absent.v,same_va,P(&same_va));
#ifdef CHECK_ROLLBACK
  struct result invalid=exec("/usr/libexec/kitsune-exec-invalid-entry",av,ep);
  cbad+=row("FE-3-old-image-survives-failed-load",err(invalid,8)&&same_va==BEFORE_EXEC&&ok(pid(),f.v),invalid.v,same_va,P(&same_va));
#endif
  cbad+=row("SELF-failed-exec-retains",task_self()==own,task_self(),own,0);
  if(cbad)done(83);
  say("FE-4-exec-enter","OBS",c.v,parent.v,P(&same_va));
  struct result rejected=exec(EXEC_PATH,av,ep);
  say("FE-4-exec-returned","FAIL",rejected.v,rejected.c,same_va);
  done(85);
 }
 bad+=row("FE-1-fork-parent",ok(me,1)&&!f.c&&f.v>1&&f.x1==0,f.v,f.x1,me.v);
 if(bad)done(80);
 struct {u32 lead,status,tail;} status={0x12345678,0xdeadbeef,0xfedcba98};
 struct result reaped=wait(f.v,&status.status,0);
 bad+=row("FE-2-parent-private-and-exec-status",ok(reaped,f.v)&&status.status==0x2a00&&status.lead==0x12345678&&status.tail==0xfedcba98&&same_va==PARENT_MARK,P(&same_va),same_va,status.status);
 struct result second=trap(2,0,0,0,0);
 if(!second.c&&second.x1==1) {
  say("FE-5-UNEXPECTED-CHILD-BODY","FAIL",second.v,pid().v,0);
  done(86);
 }
 if(second.c||second.v<=1||second.x1!=0){row("FE-5-fork",0,second.v,second.x1,second.c);done(81);}
 struct result live=kill(second.v,0);
 struct result signal=kill(second.v,15);
 status.status=0xdeadbeef;
 struct result term=wait(second.v,&status.status,0);
 struct result absent=kill(second.v,0);
 struct result duplicate=wait(second.v,&status.status,1);
 bad+=row("FE-5-kill-before-child-runs",ok(live,0)&&ok(signal,0)&&ok(term,second.v)&&status.status==0x000f&&status.lead==0x12345678&&status.tail==0xfedcba98&&err(absent,3)&&err(duplicate,10),term.v,status.status,absent.v);
 done(bad?89:0);
}
#endif

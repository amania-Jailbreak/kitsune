/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Actual kernel probes for the bounded exec transfer. No host libc. */
typedef unsigned long word;
struct Ret { word a,b; unsigned error; };
static struct Ret trap(word n,word a,word b,word c) {
 register word x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x16 __asm__("x16")=n;
 unsigned e;
 __asm__ volatile("svc #0x80\n\tcset %w[e],cs": "+r"(x0),"+r"(x1),[e]"=&r"(e) : "r"(x2),"r"(x16) : "cc","memory");
 return (struct Ret){x0,x1,e};
}
#define PTR(a) ((word)(a))
#define TARGET "/usr/bin/probe"
#define ENV_LEN (4096 - sizeof(TARGET) - 46 - sizeof("Y") - 1)
#define SAY(s) (void)trap(4,1,PTR(s),sizeof(s)-1)
static __attribute__((noreturn)) void finish(unsigned code) { trap(1,code,0,0); for(;;){} }
#ifdef REPLACEMENT
__attribute__((noreturn)) void probe(word argc,const char **argv,const char **envp) {
 if(argc!=48||argv[48]||argv[47][0]!='Y'||argv[47][1])finish(21);
 for(unsigned i=0;i<ENV_LEN;++i)if(envp[0][i]!='x')finish(22);
 if(envp[0][ENV_LEN] || envp[1])finish(23);
 SAY("[exec-vector] exact argv count and packed string budget passed\n");
 finish(42);
}
#else
static char big[4097];
static const char *args[50];
static const char *env[2];
static int too_big(struct Ret r){return r.error && r.a==7;}
__attribute__((noreturn)) void probe(void) {
 struct Ret f=trap(2,0,0,0);
 if(f.error)finish(11);
 if(f.b) {
  for(unsigned i=0;i<4096;++i)big[i]='x';
  args[0]=TARGET;
  for(unsigned i=1;i<49;++i)args[i]="";
  env[0]="Z";
  if(!too_big(trap(59,PTR(TARGET),PTR(args),PTR(env))))finish(12);
  args[48]=0;
  args[47]="Y";
  env[0]=big;
  if(!too_big(trap(59,PTR(TARGET),PTR(args),PTR(env))))finish(13);
  /* argv consumes 15 bytes for TARGET, 46 empty strings, and 2 for Y. */
  big[ENV_LEN]=0;
  trap(59,PTR(TARGET),PTR(args),PTR(env));
  finish(14);
 }
 unsigned status=0;
 struct Ret w=trap(7,f.a,PTR(&status),0);
 if(w.error||w.a!=f.a||status!=0x2a00)finish(15);
 SAY("[exec-vector] PASS excess is rejected without replacing the child\n");
 finish(0);
}
#endif

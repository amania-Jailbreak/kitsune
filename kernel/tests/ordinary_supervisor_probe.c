/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long W;
struct Result { W v, x1; unsigned carry; };
static struct Result trap(W n,W a,W b,W c,W d) {
 register W x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=d,x16 __asm__("x16")=n;
 unsigned carry;
 __asm__ volatile("svc #0x80\n\tcset %w[out],cs" : "+r"(x0),"+r"(x1),[out]"=&r"(carry) : "r"(x2),"r"(x3),"r"(x16) : "cc","memory");
 return (struct Result){x0,x1,carry};
}
#define P(p) ((W)(p))
static W tls(void){W w;__asm__ volatile("mrs %0,tpidr_el0":"=r"(w));return w;}
static int ok(struct Result r,W n){return !r.carry && r.v==n;}
static int err(struct Result r,W n){return r.carry && r.v==n;}
static __attribute__((noreturn)) void leave(unsigned c){trap(1,c,0,0,0);for(;;){}}
static void say(const char *s,W n){trap(4,1,P(s),n,0);}
#define SAY(s) say(s,sizeof(s)-1)
static W me(void){return trap(20,0,0,0,0).v;}
static W parent(void){return trap(39,0,0,0,0).v;}
static struct Result wait(W n,unsigned *status,W flags){return trap(7,n,P(status),flags,0);}
#define TARGET "/usr/bin/probe"
#ifdef REPLACEMENT
static int equal(const char *a,const char *b){while(*a && *a==*b){a++;b++;}return *a==*b;}
__attribute__((noreturn)) void probe(W argc,const char **argv,const char **env){
 if(me()!=102||parent()!=101||tls()!=0||argc!=2||!equal(argv[0],TARGET)||!equal(argv[1],"ordinary-arg")
    ||argv[2]||!equal(env[0],"KITSUNE_TEST=owned")||env[1])leave(41);
 struct Result cwd_match=trap(5,P("bin/probe"),0,0,0);
 if(cwd_match.carry||cwd_match.v<3)leave(43);
 SAY("[ordinary-supervisor] child after exec: pid=102 ppid=101 exact argv/env and CWD\n");
 leave(42);
}
#else
static volatile W private_word;
__attribute__((noreturn)) void probe(void){
 if(me()!=101||parent()!=100||!ok(trap(12,P("/usr"),0,0,0),0))leave(11);
 private_word=0x10101;
 W own_tls=0x9876;__asm__ volatile("msr tpidr_el0,%0"::"r"(own_tls):"memory");
 struct Result endpoints=trap(42,0,0,0,0);
 if(endpoints.carry||!ok(trap(92,endpoints.x1,2,1,0),0))leave(12);
 struct Result f=trap(2,0,0,0,0);
 if(f.carry||f.v!=102)leave(13);
 if(f.x1){
   if(me()!=102||parent()!=101||tls()!=own_tls||private_word!=0x10101)leave(21);
   W child_tls=0x1111;__asm__ volatile("msr tpidr_el0,%0"::"r"(child_tls):"memory");
   private_word=0x10202;
   if(!ok(trap(6,endpoints.v,0,0,0),0)||!ok(trap(4,endpoints.x1,P("P"),1,0),1))leave(22);
   const char *const args[]={TARGET,"ordinary-arg",0}, *const env[]={"KITSUNE_TEST=owned",0};
   if(!err(trap(59,P("/usr/bin/missing"),P(args),P(env),0),2)
       ||tls()!=child_tls||private_word!=0x10202)leave(23);
   trap(59,P(TARGET),P(args),P(env),0);
   leave(24);
 }
 char byte=0;
 if(!ok(trap(6,endpoints.x1,0,0,0),0))leave(14);
 if(!ok(trap(3,endpoints.v,P(&byte),1,0),1)||byte!='P'||!ok(trap(3,endpoints.v,P(&byte),1,0),0))leave(15);
 unsigned status=0;
 if(!err(wait(102,(unsigned *)1,0),14)||!ok(wait(102,&status,0),102)||status!=0x2a00
    ||!err(wait(102,&status,1),10)||me()!=101||parent()!=100||private_word!=0x10101||tls()!=own_tls)leave(16);
 // A pending child at root exit must be discarded without entering its frame.
 struct Result orphan=trap(2,0,0,0,0);
 if(orphan.carry||orphan.x1||orphan.v!=103)leave(17);
 struct Result second=trap(2,0,0,0,0);
 if(second.carry||second.x1||second.v!=104||!err(trap(2,0,0,0,0),35))leave(18);
 SAY("[ordinary-supervisor] PASS fork/exec/status=42 with private TLS/VM, CWD, inherited pipe, and exact reap\n");
 leave(0);
}
#endif

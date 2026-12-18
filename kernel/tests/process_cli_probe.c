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
static int ok(struct Result r,W v){return !r.carry&&r.v==v;}
__attribute__((noreturn)) static void leave(W v){trap(1,v,0,0,0);for(;;){}}
static int tool(const char*path,const char*s,const char*pid){
 struct Result f=trap(2,0,0,0,0);
 if(f.carry)return -1;
 if(f.x1){
  const char *argv[]={path,s,pid,0};const char *env[]={0};
  trap(59,P(path),P(argv),P(env),0);leave(90);
 }
 unsigned status=0;
 if(!ok(trap(7,f.v,P(&status),0,0),f.v))return -2;
 return (int)status;
}
__attribute__((noreturn)) void probe(void) {
 unsigned status=0;struct Result victim=trap(2,0,0,0,0);
 if(!ok(victim,102))leave(20);
 if(victim.x1){
   W now,hz;
   __asm__ volatile("isb\n\tmrs %0,cntpct_el0\n\tmrs %1,cntfrq_el0":"=&r"(now),"=r"(hz));
   static const char msg[]="[process-cli] victim parking\n";
   trap(4,1,P(msg),sizeof(msg)-1,0);
   trap((W)-90,now+8*hz,0,0,0);
   leave(44);
 }
 if(tool("/usr/bin/ps",0,0)!=0)leave(21);
 if(tool("/usr/bin/kill","-0","102")!=0)leave(22);
 if(tool("/usr/bin/kill","-TERM","102")!=0)leave(23);
 if(tool("/usr/bin/ps",0,0)!=0)leave(24);
 if(!ok(trap(7,102,P(&status),0,0),102)||status!=15)leave(25);
 if(tool("/usr/bin/kill","-0","102")!=0x100)leave(26);
 if(tool("/usr/bin/kill","-KILL","101")!=0x100)leave(27);
 if(tool("/usr/bin/kill","-TERM","nonnumeric")!=0x200)leave(28);
 static const char s[]="[process-cli] PASS real ps and kill, signal status 15, absent and permissions\n";
 trap(4,1,P(s),sizeof(s)-1,0);leave(0);
}

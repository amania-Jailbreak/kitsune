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
static int err(struct Result r,W v){return r.carry&&r.v==v;}
__attribute__((noreturn)) static void leave(W v){trap(1,v,0,0,0);for(;;){}}
__attribute__((noreturn)) void probe(void){
 unsigned s=0;
 if(!ok(trap(81,0,0,0,0),101)||!err(trap(82,0,0,0,0),1))leave(11);
 struct Result a=trap(2,0,0,0,0);
 if(!ok(a,102)||a.x1)leave(12);
 struct Result b=trap(2,0,0,0,0);
 if(!ok(b,103))leave(13);
 if(b.x1){
   if(!ok(trap(81,0,0,0,0),101)||!ok(trap(37,0,0,0,0),0)||
      !err(trap(82,101,0,0,0),3)||!ok(trap(82,0,0,0,0),0)||
      !ok(trap(81,0,0,0,0),103))leave(14);
   leave(42);
 }
 if(!err(trap(82,102,444,0,0),1)||!ok(trap(82,102,0,0,0),0)||
    !ok(trap(37,(W)-102,0,0,0),0)||!err(trap(37,(W)-102,2,0,0),45)||
    !ok(trap(37,(W)-102,9,0,0),0)||!err(trap(37,(W)-102,0,0,0),3)||
    !ok(trap(7,102,P(&s),0,0),102)||s!=9)leave(15);
 if(!ok(trap(7,103,P(&s),0,0),103)||s!=0x2a00||
    !ok(trap(81,0,0,0,0),101))leave(16);
 static const char msg[]="[group-probe] PASS real same-session membership and targeted unmaskable group signal\n";
 trap(4,1,P(msg),sizeof(msg)-1,0);leave(0);
}

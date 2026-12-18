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
#define SAY(s) trap(4,1,P(s),sizeof(s)-1,0)
__attribute__((noreturn)) void probe(void){
 unsigned s=0,pg=0;
 struct Result a=trap(2,0,0,0,0);
 if(!ok(a,102))leave(11);
 if(a.x1){
   char c=0;
   if(!ok(trap(81,0,0,0,0),102)||!ok(trap(54,0,0x40047477,P(&pg),0),0)||pg!=102)leave(12);
   SAY("[foreground] send actual ctrl-c\n");
   trap(3,0,P(&c),1,0);
   leave(13);
 }
 struct Result b=trap(2,0,0,0,0);
 if(!ok(b,103))leave(14);
 if(b.x1){if(!ok(trap(81,0,0,0,0),101))leave(15);leave(42);}
 pg=4321;
 if(!err(trap(54,0,0x80047476,P(&pg),0),1)||!ok(trap(82,102,0,0,0),0))leave(16);
 pg=102;
 if(!ok(trap(54,0,0x80047476,P(&pg),0),0))leave(17);
 char background; if(!err(trap(3,0,P(&background),1,0),45))leave(22);
 if(!ok(trap(7,102,P(&s),0,0),102)||s!=2)leave(18);
 if(!ok(trap(7,103,P(&s),0,0),103)||s!=0x2a00)leave(19);
 pg=101;
 if(!err(trap(54,0,0x80047476,P(&pg),0),45))leave(20);
 unsigned ttou=1u<<21;
 if(!ok(trap(48,1,P(&ttou),0,0),0)||!ok(trap(54,0,0x80047476,P(&pg),0),0))leave(21);
 SAY("[foreground] PASS actual VINTR killed foreground child only, tty reclaimed\n");leave(0);
}

/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long W;
struct Result { W v,x1; unsigned carry; };
static struct Result svc(W n,W a,W b,W c,W d){
 register W x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=d,x16 __asm__("x16")=n;
 unsigned carry;
 __asm__ volatile("svc #0x80\n\tcset %w[o],cs" : "+r"(x0),"+r"(x1),[o]"=&r"(carry) : "r"(x2),"r"(x3),"r"(x16) : "cc","memory");
 return (struct Result){x0,x1,carry};
}
#define P(p) ((W)(p))
static __attribute__((noreturn)) void end(unsigned c){svc(1,c,0,0,0);for(;;){}}
static int ok(struct Result r,W n){return !r.carry && r.v==n;}
static int err(struct Result r,W n){return r.carry && r.v==n;}
static int close(W fd){return ok(svc(6,fd,0,0,0),0);}
static unsigned char data[4096];
static unsigned char octet(W off){return (unsigned char)(off^(off>>7)^(off>>12));}
static __attribute__((noreturn)) void consumer(struct Result pipe,struct Result broken){
 if(svc(20,0,0,0,0).v!=102||svc(39,0,0,0,0).v!=101||!close(pipe.x1)||!close(broken.x1))end(21);
 W base=0;
 while(base<12299){
   struct Result r=svc(3,pipe.v,P(data),768,0);
   if(r.carry||!r.v||r.v>768||base+r.v>12299)end(22);
   for(W i=0;i<r.v;i++)if(data[i]!=octet(base+i))end(23);
   base+=r.v;
 }
 if(!ok(svc(3,pipe.v,P(data),1,0),0)||!close(pipe.v)||!close(broken.v))end(24);
 end(18);
}
static __attribute__((noreturn)) void producer(struct Result pipe,struct Result broken){
 if(svc(20,0,0,0,0).v!=103||svc(39,0,0,0,0).v!=101||!close(pipe.v)||!close(broken.v))end(31);
 for(W i=0;i<4096;i++)data[i]=octet(i);
 if(!ok(svc(4,pipe.x1,P(data),4096,0),4096))end(32);
 // Full ring: nonblocking alias status gives EAGAIN. Blocking invalid source
 // must park, then fail without publishing bytes when a reader creates space.
 if(!ok(svc(92,pipe.x1,4,4,0),0)||!err(svc(4,pipe.x1,P(data),1,0),35)
    ||!ok(svc(92,pipe.x1,4,0,0),0)||!err(svc(4,pipe.x1,1,1,0),14))end(33);
 for(W base=4096;base<12299;){
   W n=12299-base;if(n>1536)n=1536;
   for(W i=0;i<n;i++)data[i]=octet(base+i);
   if(!ok(svc(4,pipe.x1,P(data),n,0),n))end(34);
   base+=n;
 }
 if(!close(pipe.x1)||!ok(svc(4,broken.x1,P(data),4096,0),4096)
    ||!err(svc(4,broken.x1,P(data),1,0),32)||!close(broken.x1))end(35);
 end(42);
}
__attribute__((noreturn)) void probe(void){
 if(svc(20,0,0,0,0).v!=101)end(11);
 struct Result pipe=svc(42,0,0,0,0), broken=svc(42,0,0,0,0);
 if(pipe.carry||broken.carry)end(12);
 struct Result a=svc(2,0,0,0,0);
 if(a.carry||a.v!=102)end(13);
 if(a.x1)consumer(pipe,broken);
 struct Result b=svc(2,0,0,0,0);
 if(b.carry||b.v!=103)end(14);
 if(b.x1)producer(pipe,broken);
 if(!err(svc(2,0,0,0,0),35)||!close(pipe.v)||!close(pipe.x1)||!close(broken.v)||!close(broken.x1))end(15);
 unsigned status=0;
 if(!ok(svc(7,102,P(&status),0,0),102)||status!=0x1200)end(16);
 if(!ok(svc(7,103,P(&status),0,0),103)||status!=0x2a00||!err(svc(7,(W)-1,P(&status),1,0),10))end(17);
 static const char msg[]="[pipe-backpressure] PASS siblings, 12299 exact bytes, blocked read/write, EFAULT/EAGAIN, EOF/EPIPE, exact reaps\n";
 svc(4,1,P(msg),sizeof(msg)-1,0);end(0);
}

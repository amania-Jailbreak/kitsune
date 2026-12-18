/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long W;
static W s(W nr,W a,W b,W c) {
 register W x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=0,x16 __asm__("x16")=nr;
 __asm__ volatile("svc #0x80\n\tcneg x0,x0,cs" : "+r"(x0) : "r"(x1),"r"(x2),"r"(x3),"r"(x16) : "cc","memory");
 return x0;
}
static long pair(W syscall,W fds[2]) {
 register W x0 __asm__("x0")=0,x1 __asm__("x1")=0,x16 __asm__("x16")=syscall;
 unsigned carry;
 __asm__ volatile("svc #0x80\n\tcset %w[c],cs" : "+r"(x0),"+r"(x1),[c]"=&r"(carry) : "r"(x16) : "cc","memory");
 if(carry)return -(long)x0;
 fds[0]=x0;fds[1]=x1;return 0;
}
static __attribute__((noreturn)) void end(unsigned c){s(1,c,0,0);for(;;){}}
#define P(p) ((W)(p))
static unsigned char data[4096];
static unsigned char octet(W i){return (unsigned char)(i ^ (i>>6) ^ (i>>12));}
__attribute__((noreturn)) void probe(void) {
 W fd[2], forked[2]; char c=0;
 if(s(20,0,0,0)!=1 || pair(42,fd))end(11);
 W alias=s(41,fd[0],0,0);
 if((long)alias<0 || s(92,alias,4,4) || s(92,fd[0],3,0)!=4 ||
    s(3,fd[0],P(&c),1)!=(W)-35 || s(92,fd[0],4,0) || s(92,alias,3,0)!=0 ||
    s(3,fd[0],P(&c),1)!=(W)-45 || s(6,alias,0,0))end(12);
 if(pair(2,forked))end(13);
 if(forked[1]) {
   if(s(6,fd[0],0,0))end(21);
   // One bounded stream of 10,003 bytes; first two writes fill the ring.
   for(W base=0;base<10003;base+=sizeof data) {
     W n=10003-base;if(n>sizeof data)n=sizeof data;
     for(W i=0;i<n;i++)data[i]=octet(base+i);
     if(s(4,fd[1],P(data),n)!=n)end(22);
   }
   if(s(6,fd[1],0,0))end(23);
   end(42);
 }
 if(s(6,fd[1],0,0))end(31);
 // Park before the first writer syscall. Failed resumed copyout cannot
 // consume bytes, and the next read must receive the original sequence.
 if(s(3,fd[0],1,1)!=(W)-14)end(32);
 for(W base=0;base<10003;) {
   long n=(long)s(3,fd[0],P(data),sizeof data);
   if(n<=0 || base+(W)n>10003)end(33);
   for(long i=0;i<n;i++)if(data[i]!=octet(base+i))end(34);
   base+=(W)n;
 }
 // Child has not exited: only final close can wake this empty read to EOF.
 if(s(3,fd[0],P(&c),1)!=0)end(35);
 unsigned status=0;
 if(s(7,forked[0],P(&status),1)!=0 || s(7,forked[0],P(&status),0)!=forked[0]
    || status!=0x2a00 || s(6,fd[0],0,0))end(36);
 const char msg[]="[pipe-wake] PASS parked reader, 10003 exact bytes, invalid buffer rollback and last-close EOF\n";
 s(4,1,P(msg),sizeof(msg)-1);end(0);
}

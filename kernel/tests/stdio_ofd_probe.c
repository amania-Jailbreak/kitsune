/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long W;
static W s(W nr,W a,W b,W c) {
 register W x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x16 __asm__("x16")=nr;
 __asm__ volatile("svc #0x80\n\tcneg x0,x0,cs" : "+r"(x0) : "r"(x1),"r"(x2),"r"(x16) : "cc","memory");
 return x0;
}
static long pair(W fds[2]) {
 register W x0 __asm__("x0")=0,x1 __asm__("x1")=0,x16 __asm__("x16")=42;
 unsigned carry;
 __asm__ volatile("svc #0x80\n\tcset %w[c],cs" : "+r"(x0),"+r"(x1),[c]"=&r"(carry) : "r"(x16) : "cc","memory");
 if(carry)return -(long)x0;
 fds[0]=x0;fds[1]=x1;return 0;
}
static __attribute__((noreturn)) void end(unsigned c){s(1,c,0,0);for(;;){}}
#define P(p) ((W)(p))
__attribute__((noreturn)) void probe(void) {
 W sin=s(41,0,0,0), sout=s(41,1,0,0), fd[2]; char b='Z';
 union { W a; unsigned char b[144]; } statbuf;
 unsigned char attr[72];
 if((long)sin<3||(long)sout<3||pair(fd))end(11);
 if(s(90,fd[1],1,0)!=1||s(189,1,P(&statbuf),0)!=0||(statbuf.b[5]&0xf0)!=0x10)end(12);
 if(s(54,1,0x40487413,P(attr))!=(W)-25||s(3,1,P(&b),1)!=(W)-9||s(4,1,P("R"),1)!=1
    ||s(3,fd[0],P(&b),1)!=1||b!='R')end(13);
 if(s(6,fd[1],0,0)||s(6,1,0,0)||s(4,1,P("N"),1)!=(W)-9||s(3,fd[0],P(&b),1)!=0)end(14);
 if(s(90,sout,1,0)!=1||s(54,1,0x40487413,P(attr))||s(6,sout,0,0))end(15);
 if(s(6,0,0,0)||s(3,0,P(&b),1)!=(W)-9||s(5,P("/dev/null"),0,0)!=0
    ||s(3,0,P(&b),1)!=0||s(4,0,P("N"),1)!=(W)-9)end(16);
 if(s(189,0,P(&statbuf),0)!=0||(statbuf.b[5]&0xf0)!=0x20||statbuf.b[24]!=1
    ||s(54,0,0x40487413,P(attr))!=(W)-25)end(17);
 if(s(90,sin,0,0)!=0||s(54,0,0x40487413,P(attr))||s(6,sin,0,0))end(18);
 const char msg[]="[stdio-ofd] PASS pipe redirect, real close/reuse, modes, stat and restoration\n";
 s(4,1,P(msg),sizeof(msg)-1);end(0);
}

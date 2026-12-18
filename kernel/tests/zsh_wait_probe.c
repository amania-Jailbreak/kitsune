/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long U;
static U syscall3(U n,U x,U y,U z){
 register U a __asm__("x0")=x,b __asm__("x1")=y,c __asm__("x2")=z,s __asm__("x16")=n;
 __asm__ volatile("svc #0x80":"+r"(a):"r"(b),"r"(c),"r"(s):"cc","memory");return a;
}
#define P(x) ((U)(x))
__attribute__((noreturn)) static void end(U n){syscall3(1,n,0,0);for(;;){}}
__attribute__((noreturn)) void probe(U argc,const char **argv){
 if(argc!=2||argv[1][0]<'1'||argv[1][0]>'9'||argv[1][1])end(64);
 const U secs=argv[1][0]-'0';
 unsigned int ratio[2]={0};
 if(syscall3((U)-89,P(ratio),0,0)||!ratio[0]||!ratio[1])end(65);
 const U start=syscall3((U)-3,0,0,0);
 const U deadline=start+(1000000000UL*secs*ratio[1]+ratio[0]-1)/ratio[0];
 static const char ready[]="REAL-WAIT-CHILD-ARMED\n";
 syscall3(4,1,P(ready),sizeof(ready)-1);
 if(syscall3((U)-90,deadline,0,0)||syscall3((U)-3,0,0,0)<deadline)end(66);
 static const char done[]="REAL-WAIT-CHILD-FINISHED\n";
 syscall3(4,1,P(done),sizeof(done)-1);
 end(0);
}

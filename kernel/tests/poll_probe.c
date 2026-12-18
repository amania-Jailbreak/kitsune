// SPDX-License-Identifier: MIT OR Apache-2.0
typedef unsigned long U;
struct pollfd { int fd; short events, revents; };
static long call(long nr,U a,U b,U c){
 register U x0 __asm("x0")=a,x1 __asm("x1")=b,x2 __asm("x2")=c,x16 __asm("x16")=nr;
 __asm volatile("svc #0x80\n\tcneg x0,x0,cs":"+r"(x0):"r"(x1),"r"(x2),"r"(x16):"cc","memory");
 return x0;
}
static void pipe2(int *r,int*w){
 register U x0 __asm("x0")=0,x1 __asm("x1")=0,x16 __asm("x16")=42;
 __asm volatile("svc #0x80\n\tcneg x0,x0,cs":"+r"(x0),"+r"(x1):"r"(x16):"cc","memory");
 *r=x0;*w=x1;
}
static unsigned char buf[4096];
static __attribute__((noreturn)) void exit0(int status){call(1,status,0,0);for(;;){}}
#define CK(x,n) do{if(!(x))exit0(n);}while(0)
static long poll(struct pollfd *p,int n,int t){return call(230,(U)p,n,t);}
int main(void){
 int r,w;pipe2(&r,&w);CK(r>=0&&w>=0,10);
 int f=call(5,(U)"/hello",0,0);CK(f>=0,11);
 struct pollfd p[]={{r,1,123},{w,4,123},{-1,1,123},{100,0,123},{f,0x45,123}};
 CK(poll(p,5,0)==3&&p[0].revents==0&&p[1].revents==4&&p[2].revents==0&&p[3].revents==0x20&&p[4].revents==0x45,12);
 CK(call(4,w,(U)buf,sizeof(buf))==sizeof(buf),13);
 CK(poll(p,2,0)==1&&p[0].revents==1&&p[1].revents==0,14);
 CK(call(6,w,0,0)==0&&poll(p,1,20)==1&&p[0].revents==0x11,15);
 CK(call(3,r,(U)buf,sizeof(buf))==sizeof(buf)&&poll(p,1,0)==1&&p[0].revents==0x10,16);
 CK(!call(6,r,0,0),17);
 pipe2(&r,&w);CK(r>=0&&w>=0,18);
 p[0].fd=w;p[0].events=0;CK(!call(6,r,0,0)&&poll(p,1,0)==1&&p[0].revents==8,19);
 CK(poll(0,1,0)==-14&&poll(0,0,0)==0&&poll(0,0,10)==-45&&poll(0,129,0)==-22&&poll(0,0,-2)==-22,20);
 const char msg[]="[poll-probe] PASS actual regular/pipe readiness, pipe full/EOF/ERR, invalid fd and waits\n";
 call(4,1,(U)msg,sizeof(msg)-1);exit0(0);
}

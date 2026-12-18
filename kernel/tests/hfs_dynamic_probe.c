/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Original dynamic fixture. Volatile function slots are real eager imports.
 */
typedef unsigned long W;
extern int open(const char *, int, ...);
extern int close(int);
extern long read(int, void *, W);
extern long write(int, const void *, W);
extern void _exit(int);
static int (*volatile open_file)(const char *,int,...)=open;
static int (*volatile close_file)(int)=close;
static long (*volatile read_file)(int,void *,W)=read;
static long (*volatile write_file)(int,const void *,W)=write;
static void (*volatile finish)(int)=_exit;
static long trap(W nr,W a,W b,W c,W d,W e,W f) {
 register W x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,
    x3 __asm__("x3")=d,x4 __asm__("x4")=e,x5 __asm__("x5")=f,x16 __asm__("x16")=nr;
 __asm__ volatile("svc #0x80\n\tcneg x0,x0,cs" : "+r"(x0)
    : "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x16) : "cc","memory");
 return (long)x0;
}
#define CHECK(c,n) do{if(!(c)){finish(n);for(;;){}}}while(0)
int main(void) {
 int fd=open_file("/SENTINEL.TXT",0);
 CHECK(fd>=3,21);
 char first=0;
 CHECK(read_file(fd,&first,1)==1&&first=='K',22);
 long mapped=trap(197,0,515,1,2,fd,0);
 CHECK(mapped>0,23);
 volatile const unsigned char *p=(const unsigned char *)mapped;
 CHECK(p[0]=='K'&&p[510]=='K'&&p[511]=='K'&&p[512]=='T'&&p[513]=='S'&&p[514]=='U'&&p[515]==0&&p[4095]==0,24);
 CHECK(trap(197,0,515,3,2,fd,0)==-45&&trap(197,0,515,1,0x12,fd,0)==-45&&
       trap(197,0,515,1,2,fd,1)==-22&&trap(197,0,0x80001,1,2,fd,0)==-27&&
       trap(74,mapped,0x4000,3,0,0,0)==-13&&trap(74,mapped,0x4000,5,0,0,0)==-13,25);
 CHECK(close_file(fd)==0&&p[514]=='U'&&trap(73,mapped,0x4000,0,0,0,0)==0,26);
 static const char msg[]="[hfs-dynamic-el0] DISK-ONLY DYLD+LIBSYSTEM PASS HFS mapping, EOF zero-fill and refusal\n";
 CHECK(write_file(1,msg,sizeof(msg)-1)==sizeof(msg)-1,27);
 finish(43);
 for(;;){}
}

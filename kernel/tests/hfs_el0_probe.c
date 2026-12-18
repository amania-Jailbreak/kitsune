/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Standalone fixture, built into the HFS image only. No imported libraries.
 */
typedef unsigned long W;
static long trap(W n,W a,W b,W c) {
 register W x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x16 __asm__("x16")=n;
 __asm__ volatile("svc #0x80\n\tcneg x0,x0,cs" : "+r"(x0) : "r"(x1),"r"(x2),"r"(x16) : "cc","memory");
 return (long)x0;
}
static _Noreturn void leave(W n){trap(1,n,0,0);for(;;){}}
#define P(p) ((W)(p))
_Noreturn void probe(W argc,const char **argv,const char **env) {
 const char *path="/z-probe";
 if(argc!=1||!argv||!argv[0]||argv[1]||!env||env[0])leave(21);
 for(W i=0;i<9;i++)if(argv[0][i]!=path[i])leave(22);
 long fd=trap(5,P("/SENTINEL.TXT"),0,0);
 char s[5];
 if(fd<3||trap(199,fd,510,0)!=510||trap(3,fd,P(s),sizeof(s))!=5)leave(23);
 for(W i=0;i<5;i++)if(s[i]!="KKTSU"[i])leave(24);
 if(trap(3,fd,P(s),1)!=0||trap(6,fd,0,0)!=0||
    trap(5,P("/sentinel.txt"),1,0)!=-30||trap(5,P("/missing-from-hfs"),0,0)!=-2)leave(25);
 static const char msg[]="[hfs-el0] DISK-ONLY-MACHO PASS HFS read across extents, EOF, EROFS, ENOENT\n";
 if(trap(4,1,P(msg),sizeof(msg)-1)!=sizeof(msg)-1)leave(26);
 leave(37);
}

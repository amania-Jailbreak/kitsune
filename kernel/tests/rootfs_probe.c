/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original guest probe, not zsh. See make_rootfs_probe.py. */
typedef unsigned long u64;
typedef unsigned char u8;
struct result { u64 v; unsigned carry; };
static struct result call(u64 n,u64 a,u64 b,u64 c,u64 d) {
 register u64 x0 __asm__("x0")=a, x1 __asm__("x1")=b,x2 __asm__("x2")=c,x3 __asm__("x3")=d,x16 __asm__("x16")=n;
 unsigned carry;
 __asm__ volatile("svc #0x80\n\tcset %w[c],cs" : "+r"(x0),[c]"=&r"(carry) : "r"(x1),"r"(x2),"r"(x3),"r"(x16) : "cc","memory");
 return (struct result){x0,carry};
}
#define P(a) ((u64)(a))
static u64 len(const char *s) {u64 n=0; while(s[n])n++;return n;}
static int eq(const void *a,const void *b,u64 n){const u8*x=a,*y=b;for(u64 i=0;i<n;i++)if(x[i]!=y[i])return 0;return 1;}
static int text(const char*a,const char*b){return a&&len(a)==len(b)&&eq(a,b,len(b));}
static void say(const char*s){call(4,2,P(s),len(s),0);}
static int row(const char *name,int ok){say("[rootfs-probe] ");say(name);say(ok?": PASS\n":": FAIL\n");return !ok;}
static int failed(struct result r,u64 e){return r.carry&&r.v==e;}
static int symlink(const char*name,const char*target,const char*marker,const char*want){
 u8 st[144],buf[128];u64 n=len(target);
 if(call(190,P(name),P(st),0,0).carry||((st[5]&0xf0)!=0xa0))return 0;
 for(u64 i=0;i<sizeof(buf);i++)buf[i]=0xa5;
 struct result r=call(58,P(name),P(buf),sizeof(buf),0);
 if(r.carry||r.v!=n||!eq(buf,target,n)||buf[n]!=0xa5)return 0;
 r=call(5,P(marker),0,0,0);if(r.carry)return 0;
 u64 fd=r.v;r=call(3,fd,P(buf),sizeof(buf),0);struct result end=call(6,fd,0,0,0);
 return !r.carry&&r.v==len(want)&&eq(buf,want,r.v)&&!end.carry&&end.v==0;
}
static unsigned u16(const u8*p){return (unsigned)p[0]+256u*(unsigned)p[1];}
static int empty(void){
 u8 buf[512];u64 base=0;int dot=0,dotdot=0,ok=1;
 struct result f=call(5,P("/empty"),0,0,0);if(f.carry)return 0;
 for(unsigned b=0;b<3;b++){
  struct result r=call(196,f.v,P(buf),sizeof(buf),P(&base));
  if(r.carry||r.v>sizeof(buf)){ok=0;break;}
  if(!r.v){struct result c=call(6,f.v,0,0,0);return ok&&dot==1&&dotdot==1&&!c.carry&&c.v==0;}
  for(u64 p=0;p<r.v;){if(r.v-p<22){ok=0;break;}
   unsigned rec=u16(buf+p+16),n=u16(buf+p+18);
   if(rec<22||rec%8||rec>r.v-p||n+22>rec||buf[p+20]!=4){ok=0;break;}
   if(n==1&&buf[p+21]=='.')dot++;else if(n==2&&buf[p+21]=='.'&&buf[p+22]=='.')dotdot++;else ok=0;
   p+=rec;
  }
 }
 call(6,f.v,0,0,0);return 0;
}
__attribute__((noreturn)) void probe(u64 argc,const char**argv) {
 int bad=0;
 say("[rootfs-probe] original synthetic Mach-O; NOT zsh\n");
 bad+=row("RFS-argv",argc==4&&argv&&text(argv[0],"/bin/zsh")&&text(argv[1],"-f")&&text(argv[2],"-c")&&text(argv[3],"print -r -- kitsune-ok")&&!argv[4]);
 bad+=row("RFS-etc",symlink("/etc","private/etc","/etc/marker","ETC"));
 bad+=row("RFS-tmp",symlink("/tmp","/private/tmp","/tmp/marker","TMP"));
 bad+=row("RFS-var",symlink("/var","private/var","/var/marker","VAR"));
 bad+=row("RFS-empty",empty());
 bad+=row("RFS-dangling",failed(call(5,P("/dangling"),0,0,0),2));
 bad+=row("RFS-cycle",failed(call(5,P("/cycle-a"),0,0,0),62));
 bad+=row("RFS-host-only",failed(call(5,P("/host-only"),0,0,0),2));
 call(1,bad?91:0,0,0,0);
 for(;;){}
}

/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long U;
typedef unsigned char B;
#define P(x) ((U)(x))
#define NET "kitsune.net.en0"
#define GIFLAGS 0xc0206911UL
#define SIFLAGS 0x80206910UL
#define ADDIF 0x8040691aUL
#define DELIF 0x80206919UL
#define GIFADDR 0xc0206921UL
#define GIFNETMASK 0xc0206925UL
#define GIFBRD 0xc0206923UL
#define GIFMTU 0xc0206933UL
struct Ret { U n; unsigned c; };
static struct Ret call(U nr,U a,U b,U c,U d,U e,U f) {
    register U x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,
        x3 __asm__("x3")=d,x4 __asm__("x4")=e,x5 __asm__("x5")=f,x16 __asm__("x16")=nr;
    unsigned cflag;
    __asm__ volatile("svc #0x80\n\tcset %w[k],cs":"+r"(x0),[k]"=&r"(cflag):
       "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x16):"cc","memory");
    return (struct Ret){x0,cflag};
}
static unsigned len(const char *s){unsigned n=0;while(s[n])n++;return n;}
static void log(const char *s){call(4,1,P(s),len(s),0,0,0);}
__attribute__((noreturn)) static void end(unsigned code){call(1,code,0,0,0,0,0);for(;;){}}
static void need(int x,unsigned n){if(!x){log("udp fixture FAIL\n");end(n);}}
static int ok(struct Ret r,U v){return !r.c&&r.n==v;}
static int err(struct Ret r,U v){return r.c&&r.n==v;}
static struct Ret sock(void){return call(97,2,2,17,0,0,0);}
static struct Ret bind1(U fd,B *sa){return call(104,fd,P(sa),16,0,0,0);}
static void name(B *s,U port,B a,B b,B c,B d) {
    for(unsigned i=0;i<16;i++) s[i]=0;
    s[0]=16;s[1]=2;s[2]=port>>8;s[3]=port;
    s[4]=a;s[5]=b;s[6]=c;s[7]=d;
}
static int same(const B *a,const B *b,unsigned n){for(unsigned i=0;i<n;i++)if(a[i]!=b[i])return 0;return 1;}

static struct Ret control(U fd, U req, void *data) { return call(54,fd,req,P(data),0,0,0); }
static void interface_name(B *r) { for(unsigned i=0;i<32;i++)r[i]=0;r[0]='e';r[1]='n';r[2]='0'; }
#ifdef UDP_INIT
static void configure_ioctl(void) {
    struct Ret fd=sock();
    B alias[64]={0},r[32];
    need(!fd.c,72);
    interface_name(r);
    need(err(control(fd.n,GIFADDR,r),49),73);
    interface_name(alias);
    name(alias+16,0,192,0,2,2);
    name(alias+48,0,255,0,255,0);
    need(err(control(fd.n,ADDIF,alias),22),74);
    name(alias+48,0,255,255,255,0);
    need(ok(control(fd.n,ADDIF,alias),0),75);
    interface_name(r);
    need(ok(control(fd.n,GIFLAGS,r),0)&&!(r[16]&1),76);
    r[16]|=1;
    need(ok(control(fd.n,SIFLAGS,r),0),77);
    interface_name(r);
    need(ok(control(fd.n,GIFADDR,r),0)&&r[16]==16&&r[17]==2&&r[20]==192&&r[22]==2&&r[23]==2,78);
    need(ok(control(fd.n,GIFNETMASK,r),0)&&r[20]==255&&r[21]==255&&r[22]==255&&r[23]==0,79);
    need(ok(control(fd.n,GIFBRD,r),0)&&r[23]==255,80);
    need(ok(control(fd.n,GIFMTU,r),0)&&(r[16]+r[17]*256)==1500,81);
    r[2]='1';need(err(control(fd.n,GIFLAGS,r),6),82);
    need(err(control(fd.n,GIFLAGS,(void *)1),14),83);
    interface_name(r);
    name(r+16,0,192,0,2,3);
    need(err(control(fd.n,DELIF,r),49),88);
    name(r+16,0,192,0,2,2);
    need(ok(control(fd.n,DELIF,r),0)&&err(control(fd.n,GIFADDR,r),49),89);
    need(ok(control(fd.n,ADDIF,alias),0),90);
    interface_name(r);
    need(ok(control(fd.n,GIFLAGS,r),0)&&!(r[16]&1),91);
    r[16]|=1;
    need(ok(control(fd.n,SIFLAGS,r),0),92);
    need(ok(call(6,fd.n,0,0,0,0,0),0),84);
    log("udp: standard Darwin IPv4 ifreq reads and PID1 configure PASS\n");
}
#endif

#ifdef UDP_INIT
static struct Ret fork_pair(unsigned *child) {
    register U x0 __asm__("x0")=0,x1 __asm__("x1")=0,x16 __asm__("x16")=2;
    unsigned cflag;
    __asm__ volatile("svc #0x80\n\tcset %w[k],cs":"+r"(x0),"+r"(x1),[k]"=&r"(cflag):"r"(x16):"cc","memory");
    *child=(unsigned)x1;
    return (struct Ret){x0,cflag};
}
static void inherited_ofd(void) {
    struct Ret a=sock();
    B local[16],out[16]; unsigned n=16, child=0, status=0;
    name(local,49154,0,0,0,0);
    need(!a.c && ok(bind1(a.n,local),0),45);
    struct Ret f=fork_pair(&child);
    need(!f.c && f.n>1,46);
    if(child) {
        need(ok(call(32,a.n,P(out),P(&n),0,0,0),0) && n==16 && same(out,local,16),47);
        // Let kernel retire the descriptor at exit. It must preserve the parent's reference.
        end(0);
    }
    need(ok(call(400,f.n,P(&status),0,0,0,0),f.n) && status==0,48);
    n=16;
    need(ok(call(32,a.n,P(out),P(&n),0,0,0),0) && same(out,local,16),49);
    struct Ret b=sock();
    need(!b.c && err(bind1(b.n,local),48) && ok(call(6,a.n,0,0,0,0,0),0)
         && ok(bind1(b.n,local),0) && ok(call(6,b.n,0,0,0,0,0),0),71);
    log("udp: fork inherited OFD survives child teardown and releases on final close PASS\n");
}
#endif

__attribute__((noreturn)) void probe(void) {
#ifdef UDP_INIT
    need(ok(call(20,0,0,0,0,0,0),1),41);
    configure_ioctl();
    inherited_ofd();
    const char *path="/usr/libexec/udp-socket-guest",*argv[]={path,0},*env[]={0};
    unsigned pid=0,code=0;
    need(ok(call(244,P(&pid),P(path),0,P(argv),P(env),0),0)&&pid>1,43);
    need(ok(call(400,pid,P(&code),0,0,0,0),pid)&&code==0,44);
    log("udp: PID1 configured en0; child datagrams completed PASS\n");
#else
    need(err(call(97,30,2,17,0,0,0),47),50);
    need(err(call(97,2,1,6,0,0,0),44),51);
    need(err(call(97,2,2,6,0,0,0),43),52);
    struct Ret a=sock(),b=sock();
    need(!a.c && !b.c && a.n!=b.n,53);
    B sa[16], peer[16], addr[16], out[64]={0}; unsigned n=16;
    B request[32]; interface_name(request);
    need(ok(control(a.n,GIFADDR,request),0)&&request[23]==2,85);
    need(ok(control(a.n,GIFLAGS,request),0)&&request[16]&1,86);
    request[16]&=0xfe;
    need(err(control(a.n,SIFLAGS,request),1)&&err(control(a.n,ADDIF,request),1),87);
    log("udp: child standard ifreq read allowed, writes denied PASS\n");
    name(sa,80,0,0,0,0); need(err(bind1(a.n,sa),13),54);
    name(sa,49152,192,0,2,9); need(err(bind1(a.n,sa),49),55);
    name(sa,49152,0,0,0,0); need(ok(bind1(a.n,sa),0)&&err(bind1(b.n,sa),48),56);
    need(ok(call(32,a.n,P(addr),P(&n),0,0,0),0)&&n==16&&same(addr,sa,16),57);
    name(sa,49153,192,0,2,2); need(ok(bind1(b.n,sa),0),58);
    need(err(call(29,a.n,P(out),sizeof(out),0x80,0,0),35),59);
    name(peer,50000,192,0,3,1);
    static const char msg[]="kitsune-guest-udp";
    need(err(call(133,a.n,P(msg),sizeof(msg)-1,0,P(peer),16),51),60);
    name(peer,50000,192,0,2,1);
    need(err(call(133,a.n,1,8,0,P(peer),16),14)&&err(call(133,a.n,P(msg),1473,0,P(peer),16),40),61);
    need(ok(call(133,a.n,P(msg),sizeof(msg)-1,0,P(peer),16),sizeof(msg)-1),62);
    need(err(call(29,a.n,1,1,0,0,0),14),63);
    n=16;
    need(ok(call(29,a.n,P(out),sizeof(out),0,P(addr),P(&n)),9)&&n==16&&
         same(out,(const B *)"reply-one",9)&&same(addr,peer,16),64);
    n=16;
    need(ok(call(29,b.n,P(out),5,0x80,P(addr),P(&n)),5)&&n==16&&
         same(out,(const B *)"reply",5)&&same(addr,peer,16),65);
    need(err(call(29,b.n,P(out),sizeof(out),0x80,0,0),35),66);
    struct Ret dup=call(41,a.n,0,0,0,0,0);
    need(!dup.c && ok(call(6,a.n,0,0,0,0,0),0),67);
    name(sa,49152,0,0,0,0);
    struct Ret c=sock(); need(!c.c&&err(bind1(c.n,sa),48),68);
    need(ok(call(6,dup.n,0,0,0,0,0),0)&&ok(bind1(c.n,sa),0),69);
    need(ok(call(6,b.n,0,0,0,0,0),0)&&ok(call(6,c.n,0,0,0,0,0),0),70);
    log("udp: real socket, bind, route, checksums, demux, truncation and FD lifetime PASS\n");
#endif
    end(0);
}

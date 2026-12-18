/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original minimal CLI and staged PID1 fixture; not Apple ifconfig. */
typedef unsigned long U;
typedef unsigned char B;
#define P(x) ((U)(x))
#define NET "kitsune.net.en0"
#define ARP "kitsune.net.en0.arp"
struct Ret { U n; unsigned c; };
static inline struct Ret trap(U nr, U a, U b, U c, U d, U e, U f) {
    register U x0 __asm__("x0")=a, x1 __asm__("x1")=b, x2 __asm__("x2")=c,
        x3 __asm__("x3")=d, x4 __asm__("x4")=e, x5 __asm__("x5")=f, x16 __asm__("x16")=nr;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[k],cs": "+r"(x0), [k]"=&r"(carry):
                     "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x16): "cc","memory");
    return (struct Ret){x0,carry};
}
static unsigned len(const char *s) { unsigned n=0; while(s[n]) n++; return n; }
static int eq(const char *a, const char *b) { while (*a && *a==*b) { ++a;++b; } return *a==*b; }
static void msg(const char *s) { trap(4,1,P(s),len(s),0,0,0); }
static struct Ret ctl(const char *k, void *out, U *sz, const void *new, U n) {
    return trap(274,P(k),len(k),P(out),P(sz),P(new),n);
}
static int ok(struct Ret r) { return !r.c && r.n==0; }
static int err(struct Ret r, U e) { return r.c && r.n==e; }
__attribute__((noreturn)) static void done(unsigned v) {
    trap(1,v,0,0,0,0,0); for (;;) {}
}
static void need(int p, unsigned what) {
    if (p) return;
    msg("ifconfig: rejected or self-test failed\n"); done(what);
}
static void cat(char *b, unsigned *i, const char *s) { while (*s) b[(*i)++]=*s++; }
static void decimal(char *b, unsigned *i, unsigned n) {
    if(n>=10) decimal(b,i,n/10);
    b[(*i)++]='0'+(n%10);
}
static void draw(B *s) {
    const char *h="0123456789abcdef";
    unsigned i=0; char b[160];
    cat(b,&i,"en0: "); cat(b,&i,s[1]?"UP":"DOWN");
    cat(b,&i,s[2]==2?" carrier up":s[2]==1?" carrier down":" carrier unknown");
    cat(b,&i," mtu "); decimal(b,&i,s[14]+256U*s[15]); cat(b,&i," ether ");
    for(unsigned j=8;j<14;j++){if(j>8)b[i++]=':';b[i++]=h[s[j]>>4];b[i++]=h[s[j]&15];}
    if(s[3]) {
        cat(b,&i," inet ");
        for(unsigned j=4;j<8;j++){if(j>4)b[i++]='.';decimal(b,&i,s[j]);}
        b[i++]='/'; decimal(b,&i,s[3]);
    }
    b[i++]='\n'; b[i]=0; msg(b);
}
static void query(B *s) {
    U n=20;
    need(ok(ctl(NET,s,&n,0,0))&&n==20&&s[0]==1,20);
    draw(s);
}
static int number(const char **v, unsigned *out) {
    unsigned n=0,d=0;
    while (**v>='0'&&**v<='9') {
        if (++d>3) return 0;
        n=n*10+*((*v)++)-'0';
    }
    *out=n;
    return d!=0&&n<=255;
}
static int ip(const char **v, B *out) {
    for(unsigned j=0;j<4;j++) {
        unsigned n;
        if (!number(v,&n)) return 0;
        out[j]=n;
        if (j<3 && *((*v)++)!='.') return 0;
    }
    return 1;
}

__attribute__((noreturn)) void probe(U argc, const char **argv) {
    B s[20], c[8]={1,1,24,0,192,0,2,2}, peer[4]={192,0,2,1};
#ifdef NET_FIXTURE
    need(trap(20,0,0,0,0,0,0).n==1,21);
    query(s); need(s[1]==0&&s[2]==2&&s[3]==0&&s[8]==0x52&&s[13]==0x56,22);
    need(err(ctl(ARP,0,0,peer,4),50),23);
    c[2]=32; need(err(ctl(NET,0,0,c,8),22),24); query(s); need(s[3]==0,25);
    need(err(ctl(NET,0,0,(void *)1,8),14),26);
    c[2]=24; need(ok(ctl(NET,0,0,c,8)),27); query(s);
    need(s[1]==1&&s[3]==24&&s[7]==2&&s[16]==192&&s[18]==2&&s[19]==0,28);
    B outside[4]={192,0,3,1};
    need(err(ctl(ARP,0,0,outside,4),51),29);
    need(ok(ctl(ARP,0,0,peer,4)),30);
    c[7]=3; need(ok(ctl(NET,0,0,c,8)),31); query(s); need(s[7]==3,32);
    need(ok(ctl(ARP,0,0,peer,4)),33);
    const char *path="/usr/bin/ifconfig-kitsune";
    const char *const av[]={path,"deny-test",0}; const char *const env[]={0};
    unsigned who=0, status=0;
    need(ok(trap(244,P(&who),P(path),0,P(av),P(env),0))&&who>1,34);
    struct Ret w=trap(400,who,P(&status),0,0,0,0);
    need(!w.c&&w.n==who&&status==0,35);
    query(s); need(s[7]==3&&s[1]==1,36);
    c[1]=0; need(ok(ctl(NET,0,0,c,8))&&err(ctl(ARP,0,0,peer,4),50),37);
    query(s); need(s[1]==0,38);
    msg("ifconfig: real en0 query, readdress, ARP and role denial PASS\n");
#else
    if(argc==2&&eq(argv[1],"deny-test")) {
        query(s); need(s[7]==3&&s[1]==1,40);
        need(err(ctl(NET,0,0,c,8),1)&&err(ctl(ARP,0,0,peer,4),1),41);
        msg("ifconfig: ordinary child read allowed, writes refused PASS\n");
        done(0);
    }
    if(argc==1 || (argc==2&&eq(argv[1],"en0"))) { query(s); done(0); }
    if(argc==5&&eq(argv[1],"en0")&&eq(argv[2],"inet")) {
        const char *v=argv[3]; unsigned p;
        need(ip(&v,c+4)&&*v++=='/'&&number(&v,&p)&&!*v&&p<=30,42);
        c[2]=p;
        need(eq(argv[4],"up")||eq(argv[4],"down"),43);
        c[1]=eq(argv[4],"up");
        need(ok(ctl(NET,0,0,c,8)),44); query(s); done(0);
    }
    if(argc==4&&eq(argv[1],"en0")&&eq(argv[2],"arp")) {
        const char *v=argv[3];
        need(ip(&v,peer)&&!*v&&ok(ctl(ARP,0,0,peer,4)),45); done(0);
    }
    msg("usage: ifconfig-kitsune [en0 [inet ADDRESS/PREFIX up|down | arp ADDRESS]]\n");
    done(64);
#endif
    done(0);
}

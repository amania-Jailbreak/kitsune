/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original single-question A query tool for trusted, on-link test resolvers. */
typedef unsigned long U;
typedef unsigned char B;
#define PTR(p) ((U)(p))
#define UDP_MAX 512
struct Ret { U n; unsigned c; };
static inline struct Ret sys(U nr,U a,U b,U c,U d,U e,U f) {
    register U x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,
        x3 __asm__("x3")=d,x4 __asm__("x4")=e,x5 __asm__("x5")=f,x16 __asm__("x16")=nr;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[k],cs":"+r"(x0),[k]"=&r"(carry):
       "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x16):"cc","memory");
    return (struct Ret){x0,carry};
}
static unsigned len(const char *s){unsigned n=0;while(s[n])n++;return n;}
static void print(const char *s){sys(4,1,PTR(s),len(s),0,0,0);}
__attribute__((noreturn)) static void done(unsigned code){sys(1,code,0,0,0,0,0);for(;;){}}
static int ok(struct Ret r,U v){return !r.c&&r.n==v;}
static unsigned u16(const B *p){return (unsigned)p[0]*256+p[1];}
static void put16(B *p,unsigned n){p[0]=n>>8;p[1]=n;}
static B lower(B b){return b>='A'&&b<='Z'?b+('a'-'A'):b;}
static int bytes(const B*a,const B*b,unsigned n){for(unsigned i=0;i<n;i++)if(a[i]!=b[i])return 0;return 1;}
static int nameeq(const B*a,const B*b,unsigned n){for(unsigned i=0;i<n;i++)if(lower(a[i])!=lower(b[i]))return 0;return 1;}

#ifdef DNS_BOOT
__attribute__((noreturn)) void probe(void) {
    B cfg[8]={1,1,24,0,192,0,2,2};
    const char *key="kitsune.net.en0",*path="/usr/bin/kitsune-dns";
    const char *const av[]={path,"192.0.2.1","kit.test.",0},*const env[]={0};
    unsigned pid=0,code=0;
    if(!ok(sys(274,PTR(key),len(key),0,0,PTR(cfg),8),0))done(21);
    if(!ok(sys(244,PTR(&pid),PTR(path),0,PTR(av),PTR(env),0),0)||pid<=1)done(22);
    if(!ok(sys(400,pid,PTR(&code),0,0,0,0),pid) || (code&255))done(23);
    done(code>>8);
}
#else
static int resolver(const char*p,B addr[16]) {
    addr[0]=16;addr[1]=2;put16(addr+2,53);
    for(unsigned i=4;i<8;i++){
        unsigned n=0,digits=0;
        while(*p>='0'&&*p<='9') { if(++digits>3)return 0; n=n*10+*p++-'0'; }
        if(!digits||n>255)return 0;
        addr[i]=n;
        if(i<7&&*p++!='.')return 0;
    }
    return *p==0;
}
static unsigned qname(const char *host,B *p) {
    unsigned j=0;
    while(*host) {
        if(j>=254)return 0;
        unsigned first=j++, count=0;
        while(*host&&*host!='.') {
            B b=lower(*host++);
            if(++count>63||j>=254||!((b>='a'&&b<='z')||(b>='0'&&b<='9')||b=='-'))return 0;
            p[j++]=b;
        }
        if(!count||p[first+1]=='-'||p[j-1]=='-')return 0;
        p[first]=count;
        if(*host=='.')++host;
    }
    if(!j)return 0;
    p[j++]=0;return j;
}
/* Canonical uncompressed wire name. Only backward pointers, with a fixed
   visit bound; offsets tracked separately from the post-name cursor. */
static unsigned parse_name(const B*p,unsigned n,unsigned *cursor,B out[255]) {
    unsigned i=*cursor, end=0, steps=0,j=0;
    for(;;) {
        if(i>=n||++steps>128)return 0;
        unsigned off=i,k=p[i++];
        if((k&0xc0)==0xc0) {
            if(i>=n)return 0;
            unsigned dst=((k&0x3f)<<8)|p[i++];
            if(dst<12||dst>=off)return 0;
            if(!end)end=i;
            i=dst;continue;
        }
        if(k>63||k>n-i||j+k>=255)return 0;
        out[j++]=k;
        for(unsigned c=0;c<k;c++)out[j++]=p[i++];
        if(!k){*cursor=end?end:i;return j;}
    }
}
/* Ignore mismatched or malformed replies; report matched DNS status separately. */
static int read_answer(const B*p,unsigned n,unsigned id,const B*query,unsigned qn,B a[4]) {
    if(n<12||u16(p)!=id||!(p[2]&0x80)||(p[2]&0x78)||u16(p+4)!=1)return -1;
    B expanded[255];
    unsigned at=12,m=parse_name(p,n,&at,expanded);
    if(m!=qn||!nameeq(query,expanded,qn)||n-at<4||u16(p+at)!=1||u16(p+at+2)!=1)return -1;
    at+=4;
    if(p[2]&2)return 6; // truncated; this bounded profile cannot fall back to TCP
    unsigned rcode=p[3]&15;
    if(rcode!=0&&rcode!=3)return 5;
    unsigned answers=u16(p+6), total=answers+u16(p+8)+u16(p+10), found=0;
    if(total>64)return -1;
    for(unsigned i=0;i<total;i++) {
        m=parse_name(p,n,&at,expanded);
        if(!m||n-at<10)return -1;
        unsigned typ=u16(p+at),cls=u16(p+at+2),rdlen=u16(p+at+8);
        at+=10;
        if(rdlen>n-at)return -1;
        if(!rcode&&i<answers&&typ==1&&cls==1&&m==qn&&nameeq(query,expanded,qn)) {
            if(rdlen!=4)return -1;
            if(!found){for(unsigned j=0;j<4;j++)a[j]=p[at+j];found=1;}
        }
        at+=rdlen;
    }
    if(at!=n)return -1;
    if(rcode==3)return 3;
    return found?0:4;
}
static void address_line(const B a[4], const char *name) {
    char text[288];unsigned at=0;
#ifdef KITSUNE_HOST_COMMAND
    while(*name)text[at++]=*name++;
    const char *what=" has address ";
    while(*what)text[at++]=*what++;
#else
    (void)name;
#endif
    for(unsigned i=0;i<4;i++){
        unsigned n=a[i];
        if(n>=100)text[at++]='0'+n/100;
        if(n>=10)text[at++]='0'+(n/10)%10;
        text[at++]='0'+n%10;
        if(i!=3)text[at++]='.';
    }
    text[at++]='\n';text[at]=0;print(text);
}
__attribute__((noreturn)) void probe(U argc,const char **argv) {
    B remote[16]={0}, local[16]={16,2}, packet[UDP_MAX]={0}, buf[1472],
        random[4], peer[16], answer[4];
#ifdef KITSUNE_HOST_COMMAND
    const char *usage="usage: host NAME RESOLVER_IPV4\n";
    const unsigned server_index=2, name_index=1;
#else
    const char *usage="usage: kitsune-dns SERVER_IPV4 NAME\n";
    const unsigned server_index=1, name_index=2;
#endif
    if(argc!=3||!resolver(argv[server_index],remote)){print(usage);done(64);}
    unsigned qn=qname(argv[name_index],packet+12);
    if(!qn)done(64);
    if(!ok(sys(500,PTR(random),4,0,0,0,0),0)){print("kitsune-dns: real entropy unavailable\n");done(7);}
    unsigned id=u16(random);
    struct Ret sock=sys(97,2,2,17,0,0,0);
    if(sock.c)done(8);
    int attached=0;
    for(unsigned tries=0;tries<8;tries++){
        put16(local+2,49152+(u16(random+2)&16383)); // uniform over the range
        struct Ret b=sys(104,sock.n,PTR(local),16,0,0,0);
        if(ok(b,0)){attached=1;break;}
        if(!b.c||b.n!=48||!ok(sys(500,PTR(random+2),2,0,0,0,0),0))break;
    }
    if(!attached){sys(6,sock.n,0,0,0,0,0);done(8);}
    for(unsigned i=0;i<4;i++)((volatile B *)random)[i]=0;
    put16(packet,id);packet[2]=1;packet[5]=1; // standard query, recursion requested
    put16(packet+12+qn,1);put16(packet+14+qn,1);
    unsigned total=16+qn;
    if(!ok(sys(133,sock.n,PTR(packet),total,0,PTR(remote),16),total)){
        sys(6,sock.n,0,0,0,0,0);print("kitsune-dns: send failed\n");done(8);
    }
    int status=-1;
    for(unsigned tries=0;tries<4&&status<0;tries++){
        unsigned plen=16;
        struct Ret r=sys(29,sock.n,PTR(buf),sizeof(buf),0,PTR(peer),PTR(&plen));
        if(!r.c&&r.n<=UDP_MAX&&plen==16&&bytes(peer,remote,8)){
            status=read_answer(buf,(unsigned)r.n,id,packet+12,qn,answer);
        }
    }
    sys(6,sock.n,0,0,0,0,0);
    if(status==0){address_line(answer,argv[name_index]);done(0);}
    if(status==3){print("kitsune-dns: NXDOMAIN\n");done(3);}
    if(status==4){print("kitsune-dns: no matching A answer\n");done(4);}
    if(status==6){print("kitsune-dns: truncated answer; TCP unavailable\n");done(6);}
    print("kitsune-dns: no usable reply\n");done(5);
}
#endif

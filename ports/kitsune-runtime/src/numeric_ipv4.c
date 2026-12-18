// SPDX-License-Identifier: MIT OR Apache-2.0
// Numeric IPv4 only, using Darwin LP64 socket/addrinfo layout; never DNS.
typedef __SIZE_TYPE__ Size;
extern void *calloc(Size,Size);
extern void free(void *);
extern int *__error(void);
struct Sock4 { unsigned char len,family,port[2],address[4],zero[8]; };
struct Ai { int flags,family,type,protocol; unsigned addrlen; char *canonical;
            struct Sock4 *address; struct Ai *next; };
struct Record { struct Ai ai; struct Sock4 sock; char name[16]; };
_Static_assert(sizeof(struct Ai)==48 && sizeof(struct Sock4)==16,"Darwin LP64 ABI");
static int ipv4(const char *s,unsigned char out[4]) {
    if(!s)return 0;
    for(unsigned i=0;i<4;++i) {
        unsigned v=0,n=0;
        while(*s>='0'&&*s<='9') {
            if(n==3|| (n==1 && !v))return 0;
            v=v*10+(unsigned)(*s++-'0');++n;
        }
        if(!n||v>255)return 0;
        out[i]=(unsigned char)v;
        if(i<3 && *s++!='.')return 0;
    }
    return !*s;
}
int inet_pton(int family,const char *in,void *out) {
    if(family!=2) { *__error()=47; return -1; }
    unsigned char address[4];
    if(!ipv4(in,address))return 0;
    for(unsigned i=0;i<4;++i)((unsigned char *)out)[i]=address[i];
    return 1;
}
int getaddrinfo(const char *host,const char *service,const struct Ai *h,struct Ai **out) {
    *out=0;
    int flags=h?h->flags:0,type=h?h->type:0, protocol=h?h->protocol:0;
    if(flags&~0x1007)return 3;
    if(h&&(h->addrlen||h->canonical||h->address||h->next))return 12;
    if(h&&h->family&&h->family!=2)return 5;
    if(type&&type!=1)return 10;
    if(protocol&&protocol!=6)return 13;
    unsigned char bytes[4]; unsigned port=0;
    if(!host&&!service)return 8;
    if(host) { if(!ipv4(host,bytes))return 8; }
    else { bytes[0]=flags&1?0:127;bytes[1]=bytes[2]=0;bytes[3]=flags&1?0:1; }
    if(service) {
        if(!*service)return 8;
        while(*service) {
            if(*service<'0'||*service>'9')return 8;
            port=port*10+(unsigned)(*service++-'0');
            if(port>65535)return 8;
        }
    }
    struct Record *v=calloc(1,sizeof(*v));
    if(!v)return 6;
    v->ai=(struct Ai){flags,2,1,6,sizeof(v->sock),0,&v->sock,0};
    v->sock.len=16;v->sock.family=2;
    v->sock.port[0]=(unsigned char)(port>>8);v->sock.port[1]=(unsigned char)port;
    for(unsigned i=0;i<4;++i)v->sock.address[i]=bytes[i];
    if(host&&(flags&2)) {
        for(unsigned i=0;host[i];++i)v->name[i]=host[i];
        v->ai.canonical=v->name;
    }
    *out=&v->ai;
    return 0;
}
void freeaddrinfo(struct Ai *p) { while(p){struct Ai *next=p->next;free(p);p=next;} }
const char *gai_strerror(int code) {
    static const char *const error[]={"Success","Unsupported address","Temporary failure","Invalid address flags","Name resolution failure","Address family unsupported","Out of memory","Address unavailable","No numeric IPv4 host or service","Service unsupported","Socket type unsupported","System error","Invalid address hints","Protocol unsupported","Address result overflow"};
    return (unsigned)code<sizeof(error)/sizeof(*error)?error[code]:"Unknown address error";
}

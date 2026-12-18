/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Independent pipe consumer measuring exact stream contents, including NUL. */
typedef unsigned long W;
typedef long I;
static I trap(W nr,W a,W b,W c) {
    register W x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x16 __asm__("x16")=nr;
    __asm__ volatile("svc #0x80\n\tcneg x0,x0,cs" : "+r"(x0) : "r"(x1),"r"(x2),"r"(x16) : "cc","memory");
    return (I)x0;
}
static _Noreturn void done(int code){trap(1,(W)code,0,0);for(;;){}}
static int same(const char *a,const char *b){while(*a&&*a==*b){++a;++b;}return *a==*b;}
static unsigned char sample(W i){return (unsigned char)(i*29+11);}
_Noreturn void probe(W argc,const char **argv) {
    W start=0,count=19831;
    if(argc!=2)done(91);
    if(same(argv[1],"first"))count=13;
    else if(same(argv[1],"last")){count=517;start=19831-count;}
    else if(same(argv[1],"last3")){count=3;start=19831-count;}
    else if(!same(argv[1],"all"))done(92);
    unsigned char b[617];W got=0;
    for(;;){
        I r=trap(3,0,(W)b,sizeof b);
        if(r==-4)continue;
        if(r<0||got+(W)r>count)done(93);
        if(!r)break;
        for(W i=0;i<(W)r;++i)if(b[i]!=sample(start+got+i))done(94);
        got+=(W)r;
    }
    if(got!=count)done(95);
    static const char ok[]="[stream-check] exact bytes PASS\n";
    if(trap(4,1,(W)ok,sizeof ok-1)!=(I)(sizeof ok-1))done(96);
    done(0);
}

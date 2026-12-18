/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long U;
typedef unsigned char B;
#define P(x) ((U)(x))
struct Ret { U n; unsigned c; };
static struct Ret call(U nr,U a,U b,U c) {
    register U x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x16 __asm__("x16")=nr;
    unsigned cf;
    __asm__ volatile("svc #0x80\n\tcset %w[k],cs":"+r"(x0),[k]"=&r"(cf):"r"(x1),"r"(x2),"r"(x16):"cc","memory");
    return (struct Ret){x0,cf};
}
static void say(const char *s){U n=0;while(s[n])n++;call(4,1,P(s),n);}
__attribute__((noreturn)) static void done(unsigned code){call(1,code,0,0);for(;;){}}
static void need(int x,unsigned code){if(!x){say("rng guest: FAIL\n");done(code);}}
static struct Ret entropy(void *s,U n){return call(500,P(s),n,0);}
static int ok(struct Ret r){return !r.c&&r.n==0;}
static int err(struct Ret r,U e){return r.c&&r.n==e;}
static int all(const B *p,unsigned n,B byte){for(unsigned i=0;i<n;i++)if(p[i]!=byte)return 0;return 1;}
static int same(const B *a,const B *b,unsigned n){for(unsigned i=0;i<n;i++)if(a[i]!=b[i])return 0;return 1;}
static void set(B *p,unsigned n,B byte){for(unsigned i=0;i<n;i++)p[i]=byte;}

__attribute__((noreturn)) void probe(void) {
    B a[258],b[34];
    set(a,sizeof(a),0xa5);set(b,sizeof(b),0x5a);
    need(ok(entropy((void *)0,0)),41);
    need(err(entropy((void *)0,1),14),42);
    need(err(entropy((void *)"original read-only fixture",1),14),43);
    need(err(entropy(a+1,257),5)&&all(a,sizeof(a),0xa5),44);
    struct Ret r=entropy(a+1,32);
    if(err(r,19)) {
        need(all(a,sizeof(a),0xa5)&&err(entropy(b+1,32),19)&&all(b,sizeof(b),0x5a),45);
        say("rng guest: absent fails closed without touching buffers PASS\n");done(0);
    }
    if(err(r,5)) {
        need(all(a,sizeof(a),0xa5)&&err(entropy(b+1,32),5)&&all(b,sizeof(b),0x5a),46);
        say("rng guest: device failure leaves full buffer untouched and stays failed PASS\n");done(0);
    }
    need(ok(r)&&a[0]==0xa5&&all(a+33,225,0xa5)&&!all(a+1,32,0xa5),47);
    need(ok(entropy(b+1,32))&&b[0]==0x5a&&b[33]==0x5a&&!same(a+1,b+1,32),48);
    set(a,sizeof(a),0xa5);
    need(ok(entropy(a+1,256))&&a[0]==0xa5&&a[257]==0xa5&&!all(a+1,256,0xa5),49);
    say("rng guest: different real device buffers, length boundaries and guards PASS\n");
    done(0);
}

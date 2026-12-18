// SPDX-License-Identifier: MIT OR Apache-2.0
__thread volatile unsigned int initialized=37;
__thread volatile unsigned long zero_filled;
static unsigned long full_trap(long n,unsigned long a,unsigned long b,unsigned long c,unsigned long d,unsigned long e) {
    register unsigned long x0 asm("x0")=a,x1 asm("x1")=b,x2 asm("x2")=c,x3 asm("x3")=d,x4 asm("x4")=e;
    register long x16 asm("x16")=n;
    asm volatile("svc #0x80" : "+r"(x0) : "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x16) : "memory","cc");
    return x0;
}
static unsigned long trap(long n,unsigned long a,unsigned long b,unsigned long c) {
    return full_trap(n,a,b,c,0,0);
}
static _Alignas(16) unsigned char peer_stack[32768];
static void peer(void) {
    trap(361,0,0,0);
    __builtin_unreachable();
}
int main(int argc,char **argv) {
    if (argc==2 && argv[1][0]=='t') {
        /* A real second thread changes the context contract; do not touch
         * any TLS until after the kernel has accepted the thread request. */
        if (full_trap(360,(unsigned long)peer,0,
                      (unsigned long)(peer_stack+sizeof(peer_stack)),0,0))
            trap(1,47,0,0);
    }
    if (initialized!=37 || zero_filled || (void *)&initialized==(void *)&zero_filled) trap(1,42,0,0);
    zero_filled=19; initialized=57;
    if (zero_filled!=19 || initialized!=57) trap(1,43,0,0);
    static const char pass[]="KITSUNE TLV PRIVATE TEMPLATE PASS\n";
    trap(4,1,(unsigned long)pass,sizeof(pass)-1);
    trap(1,0,0,0);
    __builtin_unreachable();
}

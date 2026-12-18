// SPDX-License-Identifier: MIT OR Apache-2.0
// Enable one identity view for this process before replacing its image.
typedef unsigned long U;
struct R { U value; unsigned carry; };
static struct R bsd(U nr,U a,U b,U c,U d,U e,U f) {
    register U x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c;
    register U x3 __asm__("x3")=d,x4 __asm__("x4")=e,x5 __asm__("x5")=f,x16 __asm__("x16")=nr;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[carry],cs" : "+r"(x0),[carry]"=&r"(carry) :
                     "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x16):"cc","memory");
    return (struct R){x0,carry};
}
static int eq(const char *a,const char *b) {
    while (*a && *a==*b) { ++a; ++b; }
    return *a==*b;
}
__attribute__((noreturn)) static void stop(U status) {
    bsd(1,status,0,0,0,0,0); for(;;){}
}
#define ERROR(m) bsd(4,2,(U)(m),sizeof(m)-1,0,0,0)
__attribute__((noreturn)) void kitsune_compat(U argc,char **argv,char **envp) {
    static const char control[8]="KTISDRWN";
    const unsigned char mode=1;
    if(argc<3 || !eq(argv[1],"darwin") || argv[2][0]!='/') {
        ERROR("usage: kitsune-compat darwin /absolute/command [arg ...]\n");
        stop(2);
    }
    if(bsd(202,(U)control,2,0,0,(U)&mode,1).carry) {
        ERROR("kitsune-compat: Darwin identity could not be enabled\n");
        stop(1);
    }
    struct R exec=bsd(59,(U)argv[2],(U)(argv+2),(U)envp,0,0,0);
    ERROR("kitsune-compat: could not exec requested command\n");
    stop(exec.value==2?127:126);
}

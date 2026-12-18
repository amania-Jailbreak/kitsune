// SPDX-License-Identifier: MIT OR Apache-2.0
// The linker's rebase and two independent lazy records are all required.
typedef unsigned long u64;

extern int classic_left(void);
extern int classic_right(void);

static int marker=29;
static int *volatile relocated=&marker;

static u64 action(u64 number, u64 a, u64 b, u64 c) {
    register u64 x0 __asm__("x0")=a;
    register u64 x1 __asm__("x1")=b;
    register u64 x2 __asm__("x2")=c;
    register u64 x16 __asm__("x16")=number;
    __asm__ volatile("svc #0x80" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x16) : "cc", "memory");
    return x0;
}

int main(int argc, char **argv) {
    const int skip_right=argc==2 && argv[1][0]=='s';
    if (relocated!=&marker || *relocated!=29 || classic_left()!=13 ||
        (!skip_right && classic_right()!=31)) {
        (void)action(1,61,0,0);
        return 61;
    }
    static const char message[]="kitsune classic probe: rebase and two lazy imports PASS\n";
    static const char skipped[]="kitsune classic probe: unused missing import not invoked PASS\n";
    if (skip_right) (void)action(4,1,(u64)skipped,sizeof(skipped)-1);
    else (void)action(4,1,(u64)message,sizeof(message)-1);
    (void)action(1,0,0,0);
    return 0;
}

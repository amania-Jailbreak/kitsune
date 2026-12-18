// SPDX-License-Identifier: MIT OR Apache-2.0
// Original veneers built from the public signal ABI in spec/zsh-signals.json.
typedef unsigned long Word;
typedef unsigned int Mask;
typedef int SignalFlags;

typedef struct { Word handler; Mask mask; SignalFlags flags; } PublicAction;
typedef struct { Word handler, trampoline; Mask mask; SignalFlags flags; } RawAction;
_Static_assert(sizeof(PublicAction)==16 && sizeof(RawAction)==24,"Darwin LP64 sigaction ABI");
_Static_assert(__builtin_offsetof(RawAction,mask)==16,"raw mask ABI");
extern int *__error(void);
extern void kitsune_signal_trampoline(void);

static int request(Word n, Word a, Word b, Word c) {
    register Word x0 __asm__("x0")=a;
    register Word x1 __asm__("x1")=b;
    register Word x2 __asm__("x2")=c;
    register Word x16 __asm__("x16")=n;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[carry], cs"
      : "+r"(x0), [carry]"=&r"(carry) : "r"(x1),"r"(x2),"r"(x16) : "cc","memory");
    if (!carry) return (int)x0;
    *__error()=(int)x0;
    return -1;
}

int sigaction(int signo,const PublicAction *next,PublicAction *previous) {
    RawAction info;
    if (next) info=(RawAction){next->handler,(Word)kitsune_signal_trampoline,next->mask,next->flags};
    return request(46,(Word)(long)signo,next?(Word)&info:0,(Word)previous);
}

int sigprocmask(int how,const Mask *next,Mask *previous) {
    return request(48,(Word)(long)how,(Word)next,(Word)previous);
}

int sigpending(Mask *pending) {
    return request(52,(Word)pending,0,0);
}

typedef void (*Traditional)(int);
Traditional signal(int signo,Traditional next) {
    // Ignore/default transitions do not need a restartable caught handler.
    // A requested caught signal asks for BSD restart behavior; if the kernel
    // does not yet support it, report SIG_ERR rather than silently dropping it.
    Word handler=(Word)next;
    PublicAction action={handler,0,handler>1?2:0}, previous;
    if (sigaction(signo,&action,&previous)<0) return (Traditional)(Word)-1;
    return (Traditional)previous.handler;
}

typedef struct { long seconds; int microseconds; unsigned padding; } TimerTime;
typedef struct { TimerTime interval, remaining; } TimerPair;
_Static_assert(sizeof(TimerPair)==32 && __builtin_offsetof(TimerPair,remaining)==16,
               "Darwin LP64 itimerval ABI");

unsigned alarm(unsigned seconds) {
    TimerPair next={{0,0,0},{(long)seconds,0,0}}, previous={0};
    if (request(83,0,(Word)&next,(Word)&previous)<0) return (unsigned)-1;
    Word remain=(Word)previous.remaining.seconds+(previous.remaining.microseconds!=0);
    return remain>(unsigned)-1 ? (unsigned)-1 : (unsigned)remain;
}

// The libc veneer takes a pointer; raw #111 receives the 32-bit mask by
// value. The kernel owns the wait and restoration of the original mask.
int sigsuspend(const Mask *temporary) {
    if (!temporary) { *__error()=14; return -1; }
    return request(111,(Word)*temporary,0,0);
}

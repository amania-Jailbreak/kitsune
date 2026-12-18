// SPDX-License-Identifier: MIT OR Apache-2.0
extern int pick_left(void);
extern int pick_right_only(void);
extern long chain_call(unsigned long, unsigned long, unsigned long, unsigned long);
static int (*volatile left)(void)=pick_left;
static int (*volatile right)(void)=pick_right_only;
static volatile int local=9;
static volatile int *volatile rebased=&local;

static _Noreturn void done(unsigned code) {
    (void)chain_call(1,code,0,0);
    for (;;) {}
}

int main(void) {
    if (left()!=17 || right()!=25) done(91);
    if (rebased!=&local || *rebased!=9) done(92);
    const char msg[]="kitsune chain probe: ordinals and rebase PASS\n";
    if (chain_call(4,1,(unsigned long)msg,sizeof msg-1)!=(long)(sizeof msg-1)) done(93);
    done(42);
}

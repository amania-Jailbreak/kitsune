// SPDX-License-Identifier: MIT OR Apache-2.0
// Runtime validation of each generated pointer, not just counters.
typedef unsigned long Word;
extern long chain_call(Word, Word, Word, Word);
extern Word auth_read(Word, const volatile void *, unsigned, unsigned);
extern volatile Word scale_const[582] __attribute__((visibility("hidden")));
extern volatile Word scale_data_a[430] __attribute__((visibility("hidden")));
extern volatile Word scale_data_b[431] __attribute__((visibility("hidden")));
extern volatile int scale_marker __attribute__((visibility("hidden")));

static _Noreturn void done(unsigned status) {
    (void)chain_call(1,status,0,0);
    for (;;) {}
}

static void check_rebases(volatile Word *nodes, unsigned count, unsigned signed_count,
                          unsigned seed) {
    Word expected=(Word)&scale_marker;
    for (unsigned i=0;i<count;++i) {
        Word word=nodes[i];
        if (i<signed_count) word=auth_read(word,&nodes[i],seed+i,0);
        if (word!=expected) done(92);
    }
}

int main(void) {
    static const char pass[]="kitsune scale: all 1443 slots, 193 imports and IA PASS\n";
    for (unsigned i=0;i<195;++i) {
        Word value=scale_const[i];
        if (i<186) value=auth_read(value,&scale_const[i],0x2100+i,4);
        if (!value || (value>>48) || ((int (*)(void))value)()!=(int)(i%193+1))
            done(91);
    }
    check_rebases(scale_const+195, 387, 144, 0x3300);
    check_rebases(scale_data_a, 430, 74, 0x4400);
    check_rebases(scale_data_b, 431, 0, 0);
    if (scale_marker!=0x12345678) done(93);
    if (chain_call(4,1,(Word)pass,sizeof pass-1)!=(long)(sizeof pass-1)) done(94);
    done(42);
}

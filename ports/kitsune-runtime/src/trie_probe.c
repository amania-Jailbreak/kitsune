// SPDX-License-Identifier: MIT OR Apache-2.0
typedef unsigned long Word;
extern int trie_sum(int, int), trie_summary(int, int);
extern volatile int trie_count, trie_bss[8192];
extern long chain_call(Word, Word, Word, Word);
static int (*volatile sum)(int,int)=trie_sum;
static int (*volatile summary)(int,int)=trie_summary;
static volatile int *volatile count=&trie_count;
static volatile int *volatile bss=trie_bss;

static _Noreturn void done(unsigned status) {
    (void)chain_call(1,status,0,0);
    for (;;) {}
}
int main(void) {
    if (sum(7,5)!=12 || summary(7,5)!=2) done(91);
    if (*count!=7 || bss[0] || bss[4096] || bss[8191]) done(92);
    *count=14;
    bss[4096]=28;
    bss[8191]=19;
    if (*count!=14 || bss[0] || bss[4096]!=28 || bss[8191]!=19) done(93);
    const char ok[]="kitsune export trie: stripped code, writable data and BSS PASS\n";
    if (chain_call(4,1,(Word)ok,sizeof ok-1)!=(long)(sizeof ok-1)) done(94);
    done(42);
}

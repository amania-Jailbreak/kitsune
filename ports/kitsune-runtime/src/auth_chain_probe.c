// SPDX-License-Identifier: MIT OR Apache-2.0
// Test consumer uses AUT instructions rather than decoder or signer helpers.
typedef unsigned long Word;
extern int pick_left(void), pick_right_only(void);
extern long chain_call(Word, Word, Word, Word);
extern Word auth_read(Word signed_pointer, const volatile void *slot,
                      unsigned discriminator, unsigned key_and_mode);

int (*volatile chain_auth_ia)(void)=pick_left;
int (*volatile chain_auth_ib)(void)=pick_right_only;
static volatile int local_a=9, local_b=11;
volatile int *volatile chain_auth_da=&local_a;
volatile int *volatile chain_auth_db=&local_b;

static _Noreturn void done(unsigned status) {
    (void)chain_call(1,status,0,0);
    for (;;) {}
}

int main(void) {
    const Word ia=(Word)chain_auth_ia, ib=(Word)chain_auth_ib;
    const Word da=(Word)chain_auth_da, db=(Word)chain_auth_db;
    // Key index in low two bits, address-diversity flag as bit two.
    const Word a=auth_read(ia,&chain_auth_ia,0x1203,4);
    const Word b=auth_read(ib,&chain_auth_ib,0x94a1,1);
    const Word c=auth_read(da,&chain_auth_da,0x032a,6);
    const Word d=auth_read(db,&chain_auth_db,0xcd07,3);
    if (c!=(Word)&local_a || d!=(Word)&local_b) done(96);
    // Fail visibly if the hardware instructions or signer become NOPs.
    if (ia==a && ib==b && da==c && db==d) done(97);
    if ((a>>48) || (b>>48) || ((int (*)(void))a)()!=17
        || ((int (*)(void))b)()!=25) done(95);
    if (*(volatile int *)c!=9 || *(volatile int *)d!=11) done(96);
    const char message[]="kitsune auth chains: IA/IB/DA/DB bind and rebase PASS\n";
    if (chain_call(4,1,(Word)message,sizeof message-1)!=(long)(sizeof message-1)) done(98);
    done(42);
}

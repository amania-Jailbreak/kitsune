// SPDX-License-Identifier: MIT OR Apache-2.0
// Compiler ABI for unsigned 128-bit division, using only shifts/subtraction.
typedef __uint128_t U128;
U128 __udivti3(U128 n,U128 d) {
    if(!d)__builtin_trap();
    U128 quotient=0,remainder=0;
    for(unsigned i=0;i<128;++i) {
        const U128 overflow=remainder>>127;
        remainder=(remainder<<1)|(n>>127);
        n<<=1;
        const U128 take=overflow|(U128)(remainder>=d);
        remainder-=d&((U128)0-take);
        quotient=(quotient<<1)|take;
    }
    return quotient;
}

// SPDX-License-Identifier: MIT OR Apache-2.0
// Original deterministic, non-cryptographic ANSI C rand/srand profile.
typedef __UINT64_TYPE__ State;
_Static_assert(sizeof(State) == 8 && sizeof(int) == 4, "Darwin RAND_MAX is 2^31-1");

// The increment is odd and the multiplier is 1 modulo 4, giving an
// affine generator with full 64-bit state period. Keep its high 31 bits;
// low bits alone would show simple alternating patterns.
static State generator = 1;
static const State multiplier = 6364136223846793005ULL;
static const State increment = 1442695040888963407ULL;

void srand(unsigned seed) {
    // C requires the unseeded sequence to be the same as srand(1).
    __atomic_store_n(&generator, (State)seed, __ATOMIC_RELAXED);
}

int rand(void) {
    State observed = __atomic_load_n(&generator, __ATOMIC_RELAXED);
    State updated;
    do {
        updated = observed * multiplier + increment;
    } while (!__atomic_compare_exchange_n(&generator, &observed, updated,
        1, __ATOMIC_RELAXED, __ATOMIC_RELAXED));
    return (int)(updated >> 33);
}

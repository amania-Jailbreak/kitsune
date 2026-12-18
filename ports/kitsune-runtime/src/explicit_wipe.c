// SPDX-License-Identifier: MIT OR Apache-2.0
typedef __SIZE_TYPE__ Size;
// This bounded interface performs the stores even when the caller no longer
// reads the buffer. It doesn't provide a global Annex K constraint handler.
int memset_s(void *target, Size capacity, int fill, Size count) {
    const Size max = ((Size)-1) >> 1;
    if (!target || capacity > max) return 22;
    const int invalid = count > capacity;
    if (invalid) count = capacity;
    volatile unsigned char *bytes = target;
    while (count--) *bytes++ = (unsigned char)fill;
    return invalid ? 22 : 0;
}

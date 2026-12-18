// SPDX-License-Identifier: MIT OR Apache-2.0
typedef __SIZE_TYPE__ Size;
void *bsearch(const void *key, const void *base, Size n, Size size,
              int (*compare)(const void *, const void *)) {
    const unsigned char *bytes=base;
    if (!size || n > (Size)-1/size) return (void *)0;
    Size lo=0, hi=n;
    while (lo < hi) {
        const Size mid=lo+(hi-lo)/2;
        const unsigned char *entry=bytes+mid*size;
        const int relative=compare(key,entry);
        if (relative == 0) return (void *)entry;
        if (relative < 0) hi=mid;
        else lo=mid+1;
    }
    return (void *)0;
}

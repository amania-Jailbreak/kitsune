// SPDX-License-Identifier: MIT OR Apache-2.0
// First shared non-NUL byte; no locale interpretation or allocation.
char *strpbrk(const char *s, const char *accept) {
    unsigned char members[32]={0};
    for (const unsigned char *p=(const unsigned char *)accept; *p; ++p)
        members[*p/8] |= (unsigned char)(1u<<(*p%8));
    for (const unsigned char *p=(const unsigned char *)s; *p; ++p)
        if (members[*p/8] & (1u<<(*p%8))) return (char *)p;
    return 0;
}

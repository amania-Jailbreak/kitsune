// SPDX-License-Identifier: MIT OR Apache-2.0
typedef __SIZE_TYPE__ Size;
extern char *strerror(int);
Size strcspn(const char *text,const char *reject) {
    Size n=0;
    while(text[n]) {
        const char *r=reject;
        while(*r && *r!=text[n]) ++r;
        if(*r) break;
        ++n;
    }
    return n;
}
// XSI strerror_r (Darwin): copy the already implemented locale-C message.
int strerror_r(int error,char *out,Size limit) {
    if(!limit)return 34;
    const char *s=strerror(error);
    Size i=0;
    while(i+1<limit&&s[i]) {out[i]=s[i];++i;}
    out[i]=0;
    return s[i]?34:0;
}
